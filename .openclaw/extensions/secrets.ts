import { execFile } from 'child_process';
import { Type } from '@sinclair/typebox';

interface PluginConfig {
  cli_path?: string;
  default_ttl?: string;
  client_id_prefix?: string;
}

/**
 * Agent Secrets OpenClaw Plugin
 *
 * Provides secure, time-bounded credential access for AI agents using:
 * - Age encryption for secrets at rest
 * - Session-scoped leases with auto-expiration
 * - Auto-rotation hooks for dynamic credentials
 * - Multi-factor killswitch for emergency revocation
 * - Append-only audit logging
 */
export default function(api: any) {
  const config: PluginConfig = api.config || {};
  const cliPath = config.cli_path || 'secrets';
  const defaultTTL = config.default_ttl || '1h';
  const clientPrefix = config.client_id_prefix || 'openclaw';

  // Run the CLI with an argument list, never a shell string, so tool parameters can't inject commands.
  // A secret value goes on stdin, never argv. Positional names follow `--` so a leading '-' can't become a flag.
  function runCli(args: string[], okMarker = 'Success', input?: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const child = execFile(cliPath, args, { shell: false, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => {
        if (err) return reject(new Error(String(stderr || err.message)));
        if (stderr && !String(stderr).includes(okMarker)) return reject(new Error(String(stderr)));
        resolve(String(stdout).trim());
      });
      if (input !== undefined) child.stdin?.end(input);
    });
  }

  // Register: secrets_lease - Get time-bounded credential access
  api.registerTool({
    name: 'secrets_lease',
    description: 'Acquire a time-bounded lease for a secret. Returns the decrypted secret value. The lease automatically expires after the TTL.',
    parameters: Type.Object({
      name: Type.String({ description: 'Name of the secret to lease' }),
      ttl: Type.Optional(Type.String({ description: 'Lease duration (e.g., "1h", "30m", "2h"). Defaults to 1h.' })),
      client_id: Type.Optional(Type.String({ description: 'Client identifier for audit logging' }))
    }),
    async execute(_id: string, params: { name: string; ttl?: string; client_id?: string }) {
      const ttl = params.ttl || defaultTTL;
      const clientId = params.client_id || `${clientPrefix}-${Date.now()}`;
      const result = await runCli(['lease', '--ttl', ttl, '--client-id', clientId, '--', params.name]);
      return { content: [{ type: 'text', text: result }] };
    }
  });

  // Register: secrets_status - Check daemon and lease status
  api.registerTool({
    name: 'secrets_status',
    description: 'Get the status of the secrets daemon, including active leases and secret count.',
    parameters: Type.Object({}),
    async execute() {
      const result = await runCli(['status']);
      return { content: [{ type: 'text', text: result }] };
    }
  });

  // Register: secrets_revoke - Revoke a specific lease
  api.registerTool({
    name: 'secrets_revoke',
    description: 'Revoke a specific lease by ID, immediately invalidating access to that secret.',
    parameters: Type.Object({
      lease_id: Type.String({ description: 'The lease ID to revoke' })
    }),
    async execute(_id: string, params: { lease_id: string }) {
      const result = await runCli(['revoke', '--', params.lease_id]);
      return { content: [{ type: 'text', text: result || 'Lease revoked successfully' }] };
    }
  });

  // Register: secrets_killswitch - Emergency revoke all (optional, requires allowlist)
  api.registerTool({
    name: 'secrets_killswitch',
    description: 'EMERGENCY: Revoke ALL active leases immediately. Use only in emergencies.',
    parameters: Type.Object({
      confirm: Type.Boolean({ description: 'Must be true to confirm killswitch activation' })
    }),
    async execute(_id: string, params: { confirm: boolean }) {
      if (!params.confirm) {
        return { content: [{ type: 'text', text: 'Killswitch not activated. Set confirm: true to proceed.' }] };
      }
      const result = await runCli(['revoke', '--all']);
      return { content: [{ type: 'text', text: result || 'All leases revoked' }] };
    }
  }, { optional: true }); // Requires explicit allowlist

  // Register: secrets_audit - View audit log
  api.registerTool({
    name: 'secrets_audit',
    description: 'View the append-only audit log of all secret access and lease operations.',
    parameters: Type.Object({
      tail: Type.Optional(Type.Number({ description: 'Number of recent entries to show', default: 50 }))
    }),
    async execute(_id: string, params: { tail?: number }) {
      const tail = Math.max(1, Math.min(10000, Math.trunc(Number(params.tail) || 50)));
      const result = await runCli(['audit', '--tail', String(tail)]);
      return { content: [{ type: 'text', text: result }] };
    }
  });

  // Register: secrets_add - Add a new secret (optional, requires allowlist)
  api.registerTool({
    name: 'secrets_add',
    description: 'Add a new secret to the encrypted store. Rotation commands are not accepted here; set those with the CLI.',
    parameters: Type.Object({
      name: Type.String({ description: 'Name for the secret' }),
      value: Type.String({ description: 'The secret value to store' })
    }),
    async execute(_id: string, params: { name: string; value: string }) {
      // No rotate_via: the daemon runs that string at rotation time, so taking it from a tool call would hand
      // the caller deferred command execution. Operators set rotation commands with the CLI directly.
      const args = ['add', '--', params.name];
      // The value goes on stdin, never into argv or a shell string.
      await runCli(args, 'added', params.value);
      return { content: [{ type: 'text', text: 'Secret added successfully' }] };
    }
  }, { optional: true }); // Requires explicit allowlist
}
