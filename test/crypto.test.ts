import { describe, expect, it } from 'vitest';
import {
  base64UrlDecode,
  base64UrlEncode,
  bulletinSigningPayload,
  canonicalJson,
  decryptContent,
  encryptContent,
  importP256PrivateJwk,
  openKeyring,
  readerKeyThumbprint,
  sha256Base64Url,
  sha256Hex,
  unwrapRingKey,
  type RelayBulletin
} from '../src/index.js';

describe('v1 canonical JSON', () => {
  it('matches the protocol vector and rejects non-integers/non-plain values', () => {
    expect(canonicalJson({ b: 1, a: { d: 'x', c: [true, null, 'é'] }, n: -2 }))
      .toBe('{"a":{"c":[true,null,"é"],"d":"x"},"b":1,"n":-2}');
    expect(canonicalJson({ z: 1, a: 2 })).toBe(canonicalJson({ a: 2, z: 1 }));
    for (const value of [1.5, Number.NaN, Number.POSITIVE_INFINITY, undefined, () => 1, 1n, new Date()]) {
      expect(() => canonicalJson(value)).toThrow();
    }
  });
});

describe('v1 encoding vectors', () => {
  it('round-trips base64url and rejects impossible lengths', () => {
    const bytes = Uint8Array.from([0x00, 0x01, 0x02, 0xfd, 0xfe, 0xff]);
    expect(base64UrlEncode(bytes)).toBe('AAEC_f7_');
    expect([...base64UrlDecode('AAEC_f7_')]).toEqual([...bytes]);
    expect(() => base64UrlDecode('a')).toThrow();
    expect(() => base64UrlDecode('!!!!')).toThrow();
  });

  it('matches the SHA-256 vector', async () => {
    expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(await sha256Base64Url('abc')).toBe('ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0');
  });
});

describe('v1 AES-256-GCM content vector', () => {
  const key = base64UrlEncode(new Uint8Array(32));
  const iv = new Uint8Array(12);
  const header = { blog: 'alice', permlink: 'vector', kid: '2026-11', mode: 'section' };

  it('encrypts and decrypts exactly as specified', async () => {
    const payload = await encryptContent('Banksia Vault test vector', key, header, { iv });
    expect(payload.hash).toBe('sha256:41304b4ecfa77908c0413fd596cb98b24eed61a161f89b2a02e22e7b5ca62b06');
    expect(payload.ct).toBe('jMYuVj4JCk5RL7C_ztPpfQEUI7xSxV4bo1h1jzJDzDDTbCYbnjfm69w');
    expect(payload.bytes).toBe(25);
    await expect(decryptContent(payload, key, header)).resolves.toBe('Banksia Vault test vector');
    await expect(decryptContent(payload, key, { ...header, kid: '2026-12' })).rejects.toMatchObject({ code: 'VAULT_TAG' });
  });
});

describe('v1 ring-key wrap vector', () => {
  it('unwraps the fixed vector', async () => {
    const readerPub = 'BAIX5hfwtkQ5KCePlpmeaaI6TywVK99tbN9m5bgCgtTtGUp968uXcS0t2jyoWqh2Wlb0X8dYWZZS8ol8ZTBuV5Q';
    const raw = base64UrlDecode(readerPub);
    const jwk: JsonWebKey = {
      kty: 'EC',
      crv: 'P-256',
      d: base64UrlEncode(new Uint8Array(32).fill(0x11)),
      x: base64UrlEncode(raw.slice(1, 33)),
      y: base64UrlEncode(raw.slice(33, 65))
    };
    const privateKey = await importP256PrivateJwk(jwk);
    const header = {
      blog: 'alice',
      rkt: '2bad0fd610d99eae',
      period: '2026-11',
      tier: 'member',
      expires: '2026-12-27T12:00:00Z'
    };
    const entry = {
      alg: 'P256-HKDF-SHA256-A256GCM' as const,
      epk: 'BNZak5d8qj0bCBhS_1ennkZfFmBXcwS66tUF3TpIWJzzUBheiVNy32Ih6joTdVfkc_3bZ1XwW9UHw8Uz_OnJEoU',
      iv: 'IiIiIiIiIiIiIiIi',
      ct: 'pMbQ1XkUi-FH4VccdS4Wbvr2aIwtSbU6lFwid0o2SNdmCXyafhPQqxFFT7ySCxbD'
    };
    expect(await unwrapRingKey(entry, privateKey, header, 'p256:' + readerPub))
      .toBe(base64UrlEncode(new Uint8Array(32).fill(0x11)));
    expect(await readerKeyThumbprint('p256:' + readerPub)).toBe('2bad0fd610d99eae');
  });
});

describe('v1 keyring seal vector', () => {
  it('opens the fixed sealed keyring', async () => {
    const ringKey = base64UrlEncode(new Uint8Array(32).fill(0x11));
    const keyring = await openKeyring({
      alg: 'A256GCM',
      iv: 'RERERERERERERERE',
      ct: 't2d6XngOCQbYsqW_ZZA6ltWwgUH1d3KtmimsGXGxZ6ZXGYcSGGOMUf6OlZSgWkFcr6Og9s7Ot8SN_lhcrzWAZpRdmJN_s8Y7Ow'
    }, ringKey, { blog: 'alice', period: '2026-11' });
    expect(keyring).toEqual({ '2026-11': 'MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM' });
  });
});

describe('v1 bulletin signature payload vector', () => {
  it('recomputes the exact canonical payload and keyring hash', async () => {
    const bulletin = {
      v: 1,
      blog: 'alice',
      period: '2026-11',
      seq: 3,
      issued: '2026-11-27T12:00:00Z',
      keyring: { alg: 'A256GCM', iv: 'AAECAwQFBgcICQoL', ct: 'example' },
      entries: [{
        alg: 'P256-HKDF-SHA256-A256GCM',
        ct: 'example',
        epk: 'example',
        expires: '2026-12-27T12:00:00Z',
        iv: 'AAECAwQFBgcICQoL',
        rkt: 'a1b2c3d4e5f6a7b8',
        tier: 'member'
      }],
      claims: [],
      signer: 'alice',
      delegation: null
    } as unknown as RelayBulletin;
    expect(await bulletinSigningPayload(bulletin)).toBe(
      'banksia.vault.bulletin.v1|{"blog":"alice","claims":[],"delegation":null,"entries":[{"alg":"P256-HKDF-SHA256-A256GCM","ct":"example","epk":"example","expires":"2026-12-27T12:00:00Z","iv":"AAECAwQFBgcICQoL","rkt":"a1b2c3d4e5f6a7b8","tier":"member"}],"issued":"2026-11-27T12:00:00Z","keyring":{"alg":"A256GCM","ct":"example","iv":"AAECAwQFBgcICQoL"},"keyringHash":"sha256:a8c77bbae3ed01d00382382b299c11a535f7af1b7b7df67ea069dd7aa7405717","period":"2026-11","seq":3,"signer":"alice","v":1}'
    );
  });
});
