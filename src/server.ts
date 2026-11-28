// Minimal admin HTTP surface. GET only, loopback by default, bearer-token
// protected except for a deliberately tiny liveness response. No CORS and no
// write endpoints.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import type { RelayConfig } from './config.js';
import type { Logger } from './logger.js';
import type { Relay, RelayStatus } from './relay.js';

const VERSION = '0.1.0';
const TOKEN_RE = /^[A-Za-z0-9_-]{24,256}$/;

export interface AdminServerOptions {
  config: RelayConfig;
  relay: Relay;
  token: string;
  logger: Logger;
}

function securityHeaders (response: ServerResponse): void {
  response.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('X-Frame-Options', 'DENY');
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader('Cache-Control', 'no-store, max-age=0');
  response.setHeader('Pragma', 'no-cache');
  response.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  response.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}

function json (response: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  securityHeaders(response);
  response.statusCode = status;
  response.setHeader('Content-Type', 'application/json; charset=utf-8');
  response.end(body);
}

function text (response: ServerResponse, status: number, body: string): void {
  securityHeaders(response);
  response.statusCode = status;
  response.setHeader('Content-Type', 'text/plain; charset=utf-8');
  response.end(body);
}

function bearerToken (request: IncomingMessage): string {
  const header = String(request.headers.authorization || '');
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1]!.trim() : '';
}

function tokenMatches (provided: string, expected: string): boolean {
  if (!TOKEN_RE.test(provided) || !TOKEN_RE.test(expected)) return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

function metricNumber (value: number | null | undefined): string {
  return Number.isFinite(Number(value)) ? String(Number(value)) : '0';
}

export function prometheusText (status: RelayStatus, uptimeSeconds: number): string {
  return [
    '# HELP banksia_relay_up 1 when the relay certificate is valid and the process is running.',
    '# TYPE banksia_relay_up gauge',
    `banksia_relay_up ${status.ok ? 1 : 0}`,
    '# HELP banksia_relay_uptime_seconds Process uptime.',
    '# TYPE banksia_relay_uptime_seconds gauge',
    `banksia_relay_uptime_seconds ${metricNumber(uptimeSeconds)}`,
    '# HELP banksia_relay_last_block Last observed Hive head block.',
    '# TYPE banksia_relay_last_block gauge',
    `banksia_relay_last_block ${metricNumber(status.lastBlock)}`,
    '# HELP banksia_relay_pending_grants Verified payments waiting for a bulletin.',
    '# TYPE banksia_relay_pending_grants gauge',
    `banksia_relay_pending_grants ${metricNumber(status.pendingGrants)}`,
    '# HELP banksia_relay_queued_grants Grants in a signed but unpublished bulletin.',
    '# TYPE banksia_relay_queued_grants gauge',
    `banksia_relay_queued_grants ${metricNumber(status.queuedGrants)}`,
    '# HELP banksia_relay_granted_grants Grants published on chain.',
    '# TYPE banksia_relay_granted_grants counter',
    `banksia_relay_granted_grants ${metricNumber(status.grantedGrants)}`,
    '# HELP banksia_relay_pending_outbox Bulletin comments waiting to broadcast.',
    '# TYPE banksia_relay_pending_outbox gauge',
    `banksia_relay_pending_outbox ${metricNumber(status.pendingOutbox)}`,
    '# HELP banksia_relay_errors Total cycle errors since start.',
    '# TYPE banksia_relay_errors counter',
    `banksia_relay_errors ${metricNumber(status.errors)}`,
    '# HELP banksia_relay_warnings Current operational warning count.',
    '# TYPE banksia_relay_warnings gauge',
    `banksia_relay_warnings ${metricNumber(status.warnings.length)}`,
    '# HELP banksia_relay_bundle_current 1 when the relay bundle period is the current UTC month.',
    '# TYPE banksia_relay_bundle_current gauge',
    `banksia_relay_bundle_current ${status.bundleCurrent ? 1 : 0}`,
    '# HELP banksia_relay_certificate_valid 1 when the creator certificate verifies.',
    '# TYPE banksia_relay_certificate_valid gauge',
    `banksia_relay_certificate_valid ${status.certificate.valid ? 1 : 0}`,
    '# HELP banksia_relay_certificate_expires_seconds Unix time of certificate notAfter.',
    '# TYPE banksia_relay_certificate_expires_seconds gauge',
    `banksia_relay_certificate_expires_seconds ${metricNumber(status.certificate.notAfter ? Date.parse(status.certificate.notAfter) / 1000 : 0)}`,
    '# HELP banksia_relay_rc_current Current relay account RC.',
    '# TYPE banksia_relay_rc_current gauge',
    `banksia_relay_rc_current ${metricNumber(status.relayRc.rc)}`,
    ''
  ].join('\n');
}

export function createAdminServer (options: AdminServerOptions): Server {
  const started = Date.now();
  return createServer((request, response) => {
    try {
      securityHeaders(response);
      const method = String(request.method || '').toUpperCase();
      const url = new URL(request.url || '/', 'http://localhost');
      if (method !== 'GET' && method !== 'HEAD') {
        response.setHeader('Allow', 'GET, HEAD');
        json(response, 405, { error: 'method_not_allowed' });
        return;
      }

      if (url.pathname === '/health') {
        const status = options.relay.status();
        json(response, 200, {
          ok: status.certificate.valid,
          service: 'banksia-vault-relay',
          version: VERSION,
          uptimeSeconds: Math.floor((Date.now() - started) / 1000),
          certificateValid: status.certificate.valid,
          bundlePeriod: status.period,
          bundleCurrent: status.bundleCurrent,
          warnings: status.warnings,
          lastBlock: status.lastBlock
        });
        return;
      }

      if (url.pathname === '/status' || url.pathname === '/metrics') {
        if (!tokenMatches(bearerToken(request), options.token)) {
          response.setHeader('WWW-Authenticate', 'Bearer');
          json(response, 401, { error: 'unauthorized' });
          return;
        }
        const status = options.relay.status();
        if (url.pathname === '/status') {
          json(response, 200, status);
        } else {
          text(response, 200, prometheusText(status, (Date.now() - started) / 1000));
        }
        return;
      }

      json(response, 404, { error: 'not_found' });
    } catch (error) {
      options.logger.error('Admin request failed.', { error: (error as Error)?.message || 'unknown' });
      if (!response.headersSent) json(response, 500, { error: 'internal_error' });
      else response.end();
    }
  });
}

export async function startAdminServer (options: AdminServerOptions): Promise<Server> {
  if (!TOKEN_RE.test(options.token)) throw new Error('The admin token is missing or too short.');
  const server = createAdminServer(options);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.config.admin.port, options.config.admin.host, () => resolve());
  });
  return server;
}

export { VERSION };
