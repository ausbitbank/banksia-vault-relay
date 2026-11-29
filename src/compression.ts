// Shared gzip helpers for the relay bundle and keyring envelopes.
//
// The wire format matches the website: a payload may carry `comp: "gzip"`, and
// `bytes`/`hash` always describe the uncompressed data. The relay uses Node's
// zlib directly so the crypto layer stays dependency-free.
//
// Decompression is always bounded. A compressed bundle or keyring from a
// hostile writer must not be able to allocate an unbounded buffer.

import { gunzipSync, gzipSync } from 'node:zlib';

export const COMPRESSION_GZIP = 'gzip';
export const DEFAULT_DECOMPRESSED_LIMIT = 1024 * 1024;

export interface CompressedPayload {
  bytes: Uint8Array;
  comp: typeof COMPRESSION_GZIP | null;
}

export class CompressionError extends Error {
  readonly code: string;

  constructor (code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'CompressionError';
    this.code = code;
  }
}

/**
 * Gzip only when the result is strictly smaller.
 *
 * On failure the original bytes are returned, so callers can always use the
 * result and never have to branch on compression availability.
 */
export function gzipIfSmaller (bytes: Uint8Array): CompressedPayload {
  if (bytes.length === 0) return { bytes, comp: null };
  try {
    const compressed = new Uint8Array(gzipSync(bytes));
    return compressed.length < bytes.length
      ? { bytes: compressed, comp: COMPRESSION_GZIP }
      : { bytes, comp: null };
  } catch {
    return { bytes, comp: null };
  }
}

/**
 * Decompress gzip bytes with a hard output cap.
 *
 * Throws `COMPRESSION_LIMIT` when the output would exceed `limit` and
 * `COMPRESSION_INVALID` for malformed gzip.
 */
export function gunzipWithLimit (
  bytes: Uint8Array,
  limit: number = DEFAULT_DECOMPRESSED_LIMIT
): Uint8Array {
  const max = Number.isFinite(limit) && limit > 0 ? Math.trunc(limit) : DEFAULT_DECOMPRESSED_LIMIT;
  try {
    return new Uint8Array(gunzipSync(bytes, { maxOutputLength: max }));
  } catch (error) {
    const code = (error as { code?: string } | null)?.code;
    if (code === 'ERR_BUFFER_TOO_LARGE' || error instanceof RangeError) {
      throw new CompressionError('COMPRESSION_LIMIT', 'The compressed payload expands beyond the allowed size.', { cause: error });
    }
    throw new CompressionError('COMPRESSION_INVALID', 'The compressed payload is not valid gzip.', { cause: error });
  }
}
