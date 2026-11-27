// Structured logging with hard redaction.
//
// WIFs, passphrases, bearer tokens and reader private material must never reach
// stdout or a log file. Callers register exact secrets at startup; the logger
// additionally redacts WIF-shaped strings and authorization headers.

const WIF_RE = /5[HJK][1-9A-HJ-NP-Za-km-z]{49}/g;
const HEX_SIG_RE = /\b[0-9a-fA-F]{130}\b/g;
const AUTHORIZATION_RE = /(authorization\s*[:=]\s*bearer\s+)[^\s,}]+/gi;

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface LoggerOptions {
  level?: LogLevel;
  secrets?: string[];
  sink?: (line: string) => void;
}

const LEVELS: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

export class Logger {
  private level: LogLevel;
  private secrets: string[];
  private sink: (line: string) => void;

  constructor (options: LoggerOptions = {}) {
    this.level = options.level ?? 'info';
    this.secrets = (options.secrets ?? []).filter(Boolean);
    this.sink = options.sink ?? ((line: string) => process.stdout.write(line + '\n'));
  }

  setSecrets (secrets: string[]): void {
    this.secrets = secrets.filter(Boolean);
  }

  redact (value: unknown): string {
    let text = typeof value === 'string' ? value : safeJson(sanitize(value, this));
    for (const secret of this.secrets) {
      if (secret && secret.length >= 4) text = text.split(secret).join('[REDACTED]');
    }
    return text
      .replace(WIF_RE, '[REDACTED_WIF]')
      .replace(HEX_SIG_RE, '[REDACTED_SIGNATURE]')
      .replace(AUTHORIZATION_RE, '$1[REDACTED]');
  }

  private write (level: LogLevel, message: string, fields?: Record<string, unknown>): void {
    if (LEVELS[level] < LEVELS[this.level]) return;
    const entry: Record<string, unknown> = {
      ts: new Date().toISOString(),
      level,
      msg: this.redact(message)
    };
    if (fields) {
      for (const [key, value] of Object.entries(fields)) {
        if (/wif|passphrase|token|secret|private/i.test(key)) {
          entry[key] = '[REDACTED]';
        } else {
          entry[key] = typeof value === 'string' ? this.redact(value) : sanitize(value, this);
        }
      }
    }
    this.sink(safeJson(entry));
  }

  debug (message: string, fields?: Record<string, unknown>): void { this.write('debug', message, fields); }
  info (message: string, fields?: Record<string, unknown>): void { this.write('info', message, fields); }
  warn (message: string, fields?: Record<string, unknown>): void { this.write('warn', message, fields); }
  error (message: string, fields?: Record<string, unknown>): void { this.write('error', message, fields); }
}

function sanitize (value: unknown, logger: Logger, depth = 0): unknown {
  if (depth > 4) return '[TRUNCATED]';
  if (typeof value === 'string') return logger.redact(value);
  if (Array.isArray(value)) return value.slice(0, 100).map(item => sanitize(item, logger, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      out[key] = /wif|passphrase|token|secret|private/i.test(key) ? '[REDACTED]' : sanitize(item, logger, depth + 1);
    }
    return out;
  }
  return value;
}

function safeJson (value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return '"[unserializable]"';
  }
}

/** Test helper: prove arbitrary values do not leak registered secrets. */
export function redactedText (value: unknown, secrets: string[]): string {
  return new Logger({ secrets, sink: () => {} }).redact(value);
}
