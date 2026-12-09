package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/joelhooks/agent-secrets/internal/audit"
	"github.com/joelhooks/agent-secrets/internal/config"
	"github.com/joelhooks/agent-secrets/internal/killswitch"
	"github.com/joelhooks/agent-secrets/internal/lease"
	"github.com/joelhooks/agent-secrets/internal/output"
	"github.com/joelhooks/agent-secrets/internal/rotation"
	"github.com/joelhooks/agent-secrets/internal/store"
	"github.com/joelhooks/agent-secrets/internal/types"
)

// setupTestHandler creates a handler with all dependencies for testing.
func setupTestHandler(t *testing.T) (*Handler, *config.Config, func()) {
	t.Helper()

	// Create temp directory for test data
	tempDir := t.TempDir()

	cfg := &config.Config{
		Directory:       tempDir,
		SocketPath:      tempDir + "/test.sock",
		IdentityPath:    tempDir + "/identity.age",
		SecretsPath:     tempDir + "/secrets.age",
		AuditPath:       tempDir + "/audit.log",
		LeasesPath:      tempDir + "/leases.json",
		DefaultLeaseTTL: 1 * time.Hour,
		MaxLeaseTTL:     24 * time.Hour,
		RotationTimeout: 30 * time.Second,
	}

	// Initialize components
	auditLogger, err := audit.New(cfg.AuditPath)
	if err != nil {
		t.Fatalf("failed to create audit logger: %v", err)
	}

	st := store.New(cfg)
	if err := st.Init(); err != nil {
		t.Fatalf("failed to initialize store: %v", err)
	}

	lm, err := lease.NewManager(cfg, auditLogger)
	if err != nil {
		t.Fatalf("failed to create lease manager: %v", err)
	}

	re := rotation.NewExecutor(cfg, st, auditLogger)
	ks := killswitch.NewKillswitch(lm, re, st, auditLogger)

	handler := NewHandler(st, lm, re, ks, auditLogger)

	cleanup := func() {
		_ = auditLogger.Close()
	}

	return handler, cfg, cleanup
}

func TestHandleDaemonRestartReservesAndEnforcesCooldown(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	reserved := false
	handler.restartReserve = func() error {
		if reserved {
			return fmt.Errorf("daemon restart is already pending")
		}
		reserved = true
		return nil
	}
	handler.restartRelease = func() error {
		reserved = false
		return nil
	}
	request := &types.RPCRequest{JSONRPC: "2.0", Method: MethodDaemonRestart, ID: 1}
	response := handler.HandleRequest(request)

	if response.Error != nil {
		t.Fatalf("restart response error: %v", response.Error)
	}
	result, ok := response.Result.(*DaemonRestartResult)
	if !ok || !result.Accepted || !reserved {
		t.Fatalf("restart result = %#v, reserved=%v; want accepted reservation", response.Result, reserved)
	}

	second := handler.HandleRequest(request)
	if second.Error == nil || !strings.Contains(second.Error.Message, "already pending") {
		t.Fatalf("second restart = %#v, want pending error", second)
	}
}

func TestHandleDaemonRestartReleasesReservationWhenAuditFails(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	released := false
	handler.restartReserve = func() error { return nil }
	handler.restartRelease = func() error {
		released = true
		return nil
	}
	if err := handler.auditLogger.Close(); err != nil {
		t.Fatal(err)
	}
	response := handler.HandleRequest(&types.RPCRequest{JSONRPC: "2.0", Method: MethodDaemonRestart, ID: 1})
	if response.Error == nil || !strings.Contains(response.Error.Message, "failed to audit") {
		t.Fatalf("restart response = %#v, want audit error", response)
	}
	if !released {
		t.Fatal("failed audit did not release restart reservation")
	}
}

func TestHandleInit(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	result := handler.handleInit()
	if !result.Success {
		t.Errorf("expected success, got: %s", result.Message)
	}
}

func TestHandleAdd(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	params := AddParams{
		Name:      "test-secret",
		Value:     "test-value",
		RotateVia: "echo new-value",
	}

	result, err := handler.handleAdd(params)
	if err != nil {
		t.Fatalf("handleAdd failed: %v", err)
	}

	if !result.Success {
		t.Errorf("expected success, got: %s", result.Message)
	}

	// Verify secret was added
	secrets, err := handler.store.List()
	if err != nil {
		t.Fatalf("failed to list secrets: %v", err)
	}

	if len(secrets) != 1 {
		t.Fatalf("expected 1 secret, got %d", len(secrets))
	}

	if secrets[0].Name != "test-secret" {
		t.Errorf("expected secret name 'test-secret', got %s", secrets[0].Name)
	}
}

func TestHandleAddInvalidParams(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	tests := []struct {
		name   string
		params AddParams
	}{
		{"empty name", AddParams{Name: "", Value: "value"}},
		{"empty value", AddParams{Name: "name", Value: ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := handler.handleAdd(tt.params)
			if err == nil {
				t.Error("expected error, got nil")
			}
		})
	}
}

func TestHandleDelete(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	// Add a secret first
	err := handler.store.Add("test-secret", "test-value", "")
	if err != nil {
		t.Fatalf("failed to add secret: %v", err)
	}

	// Delete it
	params := DeleteParams{Name: "test-secret"}
	result, err := handler.handleDelete(params)
	if err != nil {
		t.Fatalf("handleDelete failed: %v", err)
	}

	if !result.Success {
		t.Errorf("expected success, got: %s", result.Message)
	}

	// Verify secret was deleted
	secrets, err := handler.store.List()
	if err != nil {
		t.Fatalf("failed to list secrets: %v", err)
	}

	if len(secrets) != 0 {
		t.Errorf("expected 0 secrets, got %d", len(secrets))
	}
}

func TestHandleDeleteRevokesActiveLeasesForSecret(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	if err := handler.store.Add("test-secret", "test-value", ""); err != nil {
		t.Fatalf("failed to add secret: %v", err)
	}

	if _, err := handler.leaseManager.Acquire("test-secret", "test-client", time.Hour); err != nil {
		t.Fatalf("failed to acquire lease: %v", err)
	}

	result, err := handler.handleDelete(DeleteParams{Name: "test-secret"})
	if err != nil {
		t.Fatalf("handleDelete failed: %v", err)
	}

	if !result.Success {
		t.Fatalf("expected delete success, got: %s", result.Message)
	}

	if active := handler.leaseManager.List(); len(active) != 0 {
		t.Fatalf("expected 0 active leases after delete, got %d", len(active))
	}
}

func TestHandleDeleteMissingSecret(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	_, err := handler.handleDelete(DeleteParams{Name: "missing-secret"})
	if err == nil {
		t.Fatalf("expected error for missing secret")
	}
	if !errors.Is(err, types.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}
}

func TestHandleUpdate(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	if err := handler.store.Add("test-secret", "old-value", ""); err != nil {
		t.Fatalf("failed to add secret: %v", err)
	}

	result, err := handler.handleUpdate(UpdateParams{
		Name:  "test-secret",
		Value: "new-value",
	})
	if err != nil {
		t.Fatalf("handleUpdate failed: %v", err)
	}

	if !result.Success {
		t.Fatalf("expected update success, got: %s", result.Message)
	}

	value, err := handler.store.Get("test-secret")
	if err != nil {
		t.Fatalf("failed to read secret after update: %v", err)
	}
	if value != "new-value" {
		t.Fatalf("expected updated value new-value, got %q", value)
	}
}

func TestHandleUpdateMissingSecret(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	_, err := handler.handleUpdate(UpdateParams{
		Name:  "missing-secret",
		Value: "value",
	})
	if err == nil {
		t.Fatalf("expected error for missing secret")
	}
	if !errors.Is(err, types.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}
}

func TestHandleUpdatePreservesRotationConfigWhenNotProvided(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	if err := handler.store.Add("rotating-secret", "old-value", "bin/rotate-secret"); err != nil {
		t.Fatalf("failed to add secret: %v", err)
	}

	result, err := handler.handleUpdate(UpdateParams{
		Name:  "rotating-secret",
		Value: "new-value",
	})
	if err != nil {
		t.Fatalf("handleUpdate failed: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected update success, got: %s", result.Message)
	}

	listResult, err := handler.handleList()
	if err != nil {
		t.Fatalf("handleList failed: %v", err)
	}

	if len(listResult.Secrets) != 1 {
		t.Fatalf("expected 1 secret, got %d", len(listResult.Secrets))
	}
	if listResult.Secrets[0].RotateVia != "bin/rotate-secret" {
		t.Fatalf("expected rotate_via to be preserved, got %q", listResult.Secrets[0].RotateVia)
	}
}

func TestHandleList(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	// Add multiple secrets
	secrets := []struct{ name, value string }{
		{"secret1", "value1"},
		{"secret2", "value2"},
		{"secret3", "value3"},
	}

	for _, s := range secrets {
		if err := handler.store.Add(s.name, s.value, ""); err != nil {
			t.Fatalf("failed to add secret: %v", err)
		}
	}

	if _, err := handler.leaseManager.Acquire("secret2", "test-client", time.Hour); err != nil {
		t.Fatalf("failed to acquire lease: %v", err)
	}

	result, err := handler.handleList()
	if err != nil {
		t.Fatalf("handleList failed: %v", err)
	}

	if len(result.Secrets) != 3 {
		t.Errorf("expected 3 secrets, got %d", len(result.Secrets))
	}

	// Verify values are not included (only metadata)
	for _, meta := range result.Secrets {
		if meta.Name == "" {
			t.Error("expected non-empty secret name")
		}
	}

	activeByName := make(map[string]int, len(result.Secrets))
	for _, meta := range result.Secrets {
		activeByName[meta.Name] = meta.ActiveLeases
	}

	if activeByName["secret2"] != 1 {
		t.Errorf("expected secret2 to have 1 active lease, got %d", activeByName["secret2"])
	}
	if activeByName["secret1"] != 0 {
		t.Errorf("expected secret1 to have 0 active leases, got %d", activeByName["secret1"])
	}
}

func TestHandleListNoSecretsReturnsEmptyArray(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	result, err := handler.handleList()
	if err != nil {
		t.Fatalf("handleList failed: %v", err)
	}
	if result.Secrets == nil {
		t.Fatalf("expected empty array, got nil")
	}
	if len(result.Secrets) != 0 {
		t.Fatalf("expected 0 secrets, got %d", len(result.Secrets))
	}
}

func TestHandleListIncludesRotationLeaseCountsAndContextualLeaseCommands(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	if err := handler.store.Add("alpha_token", "value-alpha", "bin/rotate-alpha"); err != nil {
		t.Fatalf("failed to add alpha secret: %v", err)
	}
	if err := handler.store.Add("beta_token", "value-beta", ""); err != nil {
		t.Fatalf("failed to add beta secret: %v", err)
	}

	if _, err := handler.leaseManager.Acquire("alpha_token", "client-a", time.Hour); err != nil {
		t.Fatalf("failed to acquire alpha lease: %v", err)
	}
	if _, err := handler.leaseManager.Acquire("alpha_token", "client-b", time.Hour); err != nil {
		t.Fatalf("failed to acquire alpha lease: %v", err)
	}
	if _, err := handler.leaseManager.Acquire("beta_token", "client-c", time.Hour); err != nil {
		t.Fatalf("failed to acquire beta lease: %v", err)
	}

	result, err := handler.handleList()
	if err != nil {
		t.Fatalf("handleList failed: %v", err)
	}
	if len(result.Secrets) != 2 {
		t.Fatalf("expected 2 secrets, got %d", len(result.Secrets))
	}

	if result.Secrets[0].Name != "alpha_token" || result.Secrets[1].Name != "beta_token" {
		t.Fatalf("expected sorted names [alpha_token beta_token], got [%s %s]", result.Secrets[0].Name, result.Secrets[1].Name)
	}

	byName := make(map[string]SecretMetadata, len(result.Secrets))
	for _, secret := range result.Secrets {
		byName[secret.Name] = secret
	}

	if byName["alpha_token"].RotateVia == "" {
		t.Fatalf("expected alpha_token to report rotation configuration")
	}
	if byName["beta_token"].RotateVia != "" {
		t.Fatalf("expected beta_token to have no rotation configuration, got %q", byName["beta_token"].RotateVia)
	}
	if byName["alpha_token"].ActiveLeases != 2 {
		t.Fatalf("expected alpha_token to have 2 active leases, got %d", byName["alpha_token"].ActiveLeases)
	}
	if byName["beta_token"].ActiveLeases != 1 {
		t.Fatalf("expected beta_token to have 1 active lease, got %d", byName["beta_token"].ActiveLeases)
	}

	// The list metadata directly supports contextual lease next actions per secret.
	leaseCommands := make([]string, 0, len(result.Secrets))
	for _, secret := range result.Secrets {
		leaseCommands = append(leaseCommands, fmt.Sprintf("secrets lease %s", secret.Name))
	}
	if leaseCommands[0] != "secrets lease alpha_token" || leaseCommands[1] != "secrets lease beta_token" {
		t.Fatalf("expected contextual lease commands, got %#v", leaseCommands)
	}
}

func TestHandleListReturnsSecretsSortedByName(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	// Add names in non-lexicographic order.
	names := []string{"zeta", "delta", "alpha", "theta", "beta", "gamma", "eta"}
	for _, name := range names {
		if err := handler.store.Add(name, "value-"+name, ""); err != nil {
			t.Fatalf("failed to add secret %q: %v", name, err)
		}
	}

	result, err := handler.handleList()
	if err != nil {
		t.Fatalf("handleList failed: %v", err)
	}

	expected := []string{"alpha", "beta", "delta", "eta", "gamma", "theta", "zeta"}
	if len(result.Secrets) != len(expected) {
		t.Fatalf("expected %d secrets, got %d", len(expected), len(result.Secrets))
	}

	for i, want := range expected {
		if got := result.Secrets[i].Name; got != want {
			t.Fatalf("expected secret[%d]=%q, got %q", i, want, got)
		}
	}
}

func TestHandleLease(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	// Add a secret
	err := handler.store.Add("test-secret", "test-value", "")
	if err != nil {
		t.Fatalf("failed to add secret: %v", err)
	}

	params := LeaseParams{
		SecretName: "test-secret",
		ClientID:   "test-client",
		TTL:        "1h",
	}

	result, err := handler.handleLease(params)
	if err != nil {
		t.Fatalf("handleLease failed: %v", err)
	}

	if result.LeaseID == "" {
		t.Error("expected non-empty lease ID")
	}

	if result.Value != "test-value" {
		t.Errorf("expected value 'test-value', got %s", result.Value)
	}

	if result.ExpiresAt.IsZero() {
		t.Error("expected non-zero expiration time")
	}
}

func TestHandleLeaseInvalidTTL(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	// Add a secret
	err := handler.store.Add("test-secret", "test-value", "")
	if err != nil {
		t.Fatalf("failed to add secret: %v", err)
	}

	params := LeaseParams{
		SecretName: "test-secret",
		ClientID:   "test-client",
		TTL:        "invalid",
	}

	_, err = handler.handleLease(params)
	if err == nil {
		t.Error("expected error for invalid TTL, got nil")
	}
}

func TestHandleRevoke(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	// Add a secret and acquire a lease
	err := handler.store.Add("test-secret", "test-value", "")
	if err != nil {
		t.Fatalf("failed to add secret: %v", err)
	}

	lse, err := handler.leaseManager.Acquire("test-secret", "test-client", 1*time.Hour)
	if err != nil {
		t.Fatalf("failed to acquire lease: %v", err)
	}

	// Revoke it
	params := RevokeParams{LeaseID: lse.ID}
	result, err := handler.handleRevoke(params)
	if err != nil {
		t.Fatalf("handleRevoke failed: %v", err)
	}

	if !result.Success {
		t.Errorf("expected success, got: %s", result.Message)
	}

	// Verify lease was revoked
	active := handler.leaseManager.List()
	if len(active) != 0 {
		t.Errorf("expected 0 active leases, got %d", len(active))
	}
}

func TestHandleRevokeAll(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	// Add a secret and acquire multiple leases from different clients
	// (same client+secret deduplicates — ADR-0110)
	err := handler.store.Add("test-secret", "test-value", "")
	if err != nil {
		t.Fatalf("failed to add secret: %v", err)
	}

	for i := 0; i < 3; i++ {
		_, err := handler.leaseManager.Acquire("test-secret", fmt.Sprintf("client-%d", i), 1*time.Hour)
		if err != nil {
			t.Fatalf("failed to acquire lease: %v", err)
		}
	}

	result, err := handler.handleRevokeAll()
	if err != nil {
		t.Fatalf("handleRevokeAll failed: %v", err)
	}

	if !result.Success {
		t.Errorf("expected success, got: %s", result.Message)
	}

	if result.LeasesRevoked != 3 {
		t.Errorf("expected 3 leases revoked, got %d", result.LeasesRevoked)
	}

	// Verify all leases were revoked
	active := handler.leaseManager.List()
	if len(active) != 0 {
		t.Errorf("expected 0 active leases, got %d", len(active))
	}
}

func TestHandleAudit(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	// Perform some operations to generate audit entries
	_ = handler.store.Add("test-secret", "test-value", "")
	_, _ = handler.leaseManager.Acquire("test-secret", "test-client", 1*time.Hour)

	params := AuditParams{Tail: 10}
	result, err := handler.handleAudit(params)
	if err != nil {
		t.Fatalf("handleAudit failed: %v", err)
	}

	if len(result.Entries) == 0 {
		t.Error("expected at least one audit entry")
	}
}

func TestHandleStatus(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	// Add some secrets and leases
	_ = handler.store.Add("secret1", "value1", "")
	_ = handler.store.Add("secret2", "value2", "")
	_, _ = handler.leaseManager.Acquire("secret1", "client1", 1*time.Hour)

	status, err := handler.handleStatus()
	if err != nil {
		t.Fatalf("handleStatus failed: %v", err)
	}

	if status.SecretsCount != 2 {
		t.Errorf("expected 2 secrets, got %d", status.SecretsCount)
	}

	if status.ActiveLeases != 1 {
		t.Errorf("expected 1 active lease, got %d", status.ActiveLeases)
	}
}

// TestHandleAddWritesAuditEntry covers the gap that made a lost secret
// untraceable: adding a secret used to leave no record at all, so once the
// store was overwritten nothing on disk showed the secret had ever existed.
func TestHandleAddWritesAuditEntry(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	response := handler.HandleRequest(&types.RPCRequest{
		JSONRPC: "2.0",
		Method:  MethodAdd,
		Params:  AddParams{Name: "mytoken", Value: "topsecret-value-1"},
		ID:      1,
	})
	if response.Error != nil {
		t.Fatalf("handleAdd failed: %v", response.Error)
	}

	entries, err := handler.auditLogger.Tail(10)
	if err != nil {
		t.Fatalf("failed to read audit log: %v", err)
	}

	found := false
	for _, entry := range entries {
		if entry.Action == types.ActionSecretAdd && entry.SecretName == "mytoken" && entry.Success {
			found = true
		}
	}
	if !found {
		t.Errorf("no successful %s audit entry for \"mytoken\"; entries: %+v", types.ActionSecretAdd, entries)
	}
}

func TestHandleRequest(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	tests := []struct {
		name      string
		method    string
		params    interface{}
		expectErr bool
		errCode   int
	}{
		{
			name:   "init method",
			method: MethodInit,
			params: InitParams{},
		},
		{
			name:   "add method",
			method: MethodAdd,
			params: AddParams{Name: "test", Value: "value"},
		},
		{
			name:   "update method",
			method: MethodUpdate,
			params: UpdateParams{Name: "test", Value: "updated"},
		},
		{
			name:      "get method (not allowed)",
			method:    MethodGet,
			params:    GetParams{Name: "test"},
			expectErr: true,
			errCode:   types.RPCUnauthorized,
		},
		{
			name:      "unknown method",
			method:    "secrets.unknown",
			params:    nil,
			expectErr: true,
			errCode:   types.RPCMethodNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &types.RPCRequest{
				JSONRPC: "2.0",
				Method:  tt.method,
				Params:  tt.params,
				ID:      1,
			}

			resp := handler.HandleRequest(req)

			if tt.expectErr {
				if resp.Error == nil {
					t.Error("expected error, got nil")
				}
				if resp.Error != nil && tt.errCode != 0 && resp.Error.Code != tt.errCode {
					t.Errorf("expected error code %d, got %d", tt.errCode, resp.Error.Code)
				}
			} else {
				if resp.Error != nil {
					t.Errorf("unexpected error: %v", resp.Error.Message)
				}
				if resp.Result == nil {
					t.Error("expected result, got nil")
				}
			}
		})
	}
}

func TestHandleRequestUpdateAndDeleteMissingSecretReturnRPCErrorEnvelope(t *testing.T) {
	handler, _, cleanup := setupTestHandler(t)
	defer cleanup()

	tests := []struct {
		name   string
		method string
		params interface{}
	}{
		{
			name:   "update missing secret",
			method: MethodUpdate,
			params: UpdateParams{Name: "missing-secret", Value: "new-value"},
		},
		{
			name:   "delete missing secret",
			method: MethodDelete,
			params: DeleteParams{Name: "missing-secret"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &types.RPCRequest{
				JSONRPC: "2.0",
				Method:  tt.method,
				Params:  tt.params,
				ID:      "req-1",
			}

			resp := handler.HandleRequest(req)
			if resp.JSONRPC != "2.0" {
				t.Fatalf("expected jsonrpc 2.0, got %q", resp.JSONRPC)
			}
			if resp.ID != "req-1" {
				t.Fatalf("expected response id req-1, got %v", resp.ID)
			}
			if resp.Result != nil {
				t.Fatalf("expected nil result on error, got %#v", resp.Result)
			}
			if resp.Error == nil {
				t.Fatalf("expected RPC error envelope")
			}
			if resp.Error.Code != types.RPCSecretNotFound {
				t.Fatalf("expected RPCSecretNotFound, got %d", resp.Error.Code)
			}
			if strings.TrimSpace(resp.Error.Message) == "" {
				t.Fatalf("expected non-empty error message")
			}
		})
	}
}

func TestHandlerErrorsRenderFixFieldAndDaemonConnectionSuggestion(t *testing.T) {
	handler, cfg, cleanup := setupTestHandler(t)
	defer cleanup()

	_, updateErr := handler.handleUpdate(UpdateParams{Name: "missing-secret", Value: "new-value"})
	_, deleteErr := handler.handleDelete(DeleteParams{Name: "missing-secret"})

	// Replace with a non-initialized store to force list failure.
	handler.store = store.New(cfg)
	_, listErr := handler.handleList()

	tests := []struct {
		name            string
		command         string
		err             error
		wantFixContains string
	}{
		{
			name:            "update missing secret",
			command:         "secrets update",
			err:             updateErr,
			wantFixContains: "Check available secrets",
		},
		{
			name:            "delete missing secret",
			command:         "secrets delete",
			err:             deleteErr,
			wantFixContains: "Check available secrets",
		},
		{
			name:            "list store not initialized",
			command:         "secrets list",
			err:             listErr,
			wantFixContains: "Initialize the store: secrets init",
		},
		{
			name:            "daemon connection",
			command:         "secrets list",
			err:             types.ErrDaemonNotRunning,
			wantFixContains: "Start the daemon: secrets serve &",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.err == nil {
				t.Fatalf("test setup error is nil")
			}
			resp := output.Error(tt.command, tt.err)
			if resp.Error == nil || strings.TrimSpace(resp.Error.Message) == "" {
				t.Fatalf("expected error details in response envelope")
			}
			if strings.TrimSpace(resp.Fix) == "" {
				t.Fatalf("expected non-empty fix field")
			}
			if !strings.Contains(resp.Fix, tt.wantFixContains) {
				t.Fatalf("expected fix to contain %q, got %q", tt.wantFixContains, resp.Fix)
			}
		})
	}
}

func TestUnmarshalParams(t *testing.T) {
	tests := []struct {
		name      string
		input     interface{}
		target    interface{}
		expectErr bool
	}{
		{
			name:   "valid map params",
			input:  map[string]interface{}{"name": "test", "value": "val"},
			target: &AddParams{},
		},
		{
			name:   "valid struct params",
			input:  AddParams{Name: "test", Value: "val"},
			target: &AddParams{},
		},
		{
			name:      "nil params",
			input:     nil,
			target:    &AddParams{},
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := unmarshalParams(tt.input, tt.target)
			if tt.expectErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.expectErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestJSONSerialization(t *testing.T) {
	// Test that all param/result types serialize correctly
	tests := []interface{}{
		AddParams{Name: "test", Value: "val", RotateVia: "cmd"},
		UpdateParams{Name: "test", Value: "next"},
		DeleteParams{Name: "test"},
		LeaseParams{SecretName: "test", ClientID: "client", TTL: "1h"},
		RevokeParams{LeaseID: "id"},
		RotateParams{SecretName: "test"},
		AuditParams{Tail: 10},
		AddResult{Success: true, Message: "ok"},
		UpdateResult{Success: true, Message: "ok"},
		LeaseResult{LeaseID: "id", Value: "val", ExpiresAt: time.Now()},
	}

	for _, obj := range tests {
		t.Run("", func(t *testing.T) {
			data, err := json.Marshal(obj)
			if err != nil {
				t.Errorf("marshal failed: %v", err)
			}

			// Unmarshal back to verify round-trip
			if err := json.Unmarshal(data, &obj); err != nil {
				t.Errorf("unmarshal failed: %v", err)
			}
		})
	}
}
