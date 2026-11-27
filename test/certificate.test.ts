import { describe, expect, it } from 'vitest';
import {
  certificateHash,
  delegationSigningPayload,
  relayCertificateFromAccount,
  verifyRelayCertificate
} from '../src/certificate.js';
import { signPostingPayload } from '../src/signing.js';
import type { RelayCertificate } from '../src/certificate.js';
import { accountWithMetadata, BLOG, makeCertificate, RELAY } from './helpers.js';

describe('relay delegation certificate', () => {
  it('verifies a creator-signed certificate and the relay posting authority', async () => {
    const fixture = await makeCertificate();
    const creator = accountWithMetadata(BLOG, fixture.creatorPublicKey, fixture.cert);
    const relay = accountWithMetadata(RELAY, fixture.relayPublicKey);
    const parsed = relayCertificateFromAccount(creator);
    expect(parsed).not.toBeNull();

    const result = await verifyRelayCertificate(parsed, {
      blog: BLOG,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey,
      creatorAccount: creator,
      relayAccountObject: relay
    });
    expect(result.ok).toBe(true);
    expect(result.hash).toBe(fixture.certHash);
  });

  it('rejects expired, not-yet-valid, wrong-scope and wrong-key certificates', async () => {
    const expired = await makeCertificate({
      notBefore: new Date(Date.now() - 10 * 86_400_000).toISOString(),
      notAfter: new Date(Date.now() - 86_400_000).toISOString()
    });
    const creator = accountWithMetadata(BLOG, expired.creatorPublicKey, expired.cert);
    const relay = accountWithMetadata(RELAY, expired.relayPublicKey);
    const options = {
      blog: BLOG,
      relayAccount: RELAY,
      relayPublicKey: expired.relayPublicKey,
      creatorAccount: creator,
      relayAccountObject: relay
    };
    expect((await verifyRelayCertificate(expired.cert, options)).reason).toBe('expired');

    const future = await makeCertificate({
      notBefore: new Date(Date.now() + 86_400_000).toISOString(),
      notAfter: new Date(Date.now() + 10 * 86_400_000).toISOString()
    });
    expect((await verifyRelayCertificate(future.cert, {
      ...options,
      relayPublicKey: future.relayPublicKey,
      creatorAccount: accountWithMetadata(BLOG, future.creatorPublicKey, future.cert)
    })).reason).toBe('not-yet-valid');

    const scoped = await makeCertificate({ scope: ['bulletin'] });
    expect((await verifyRelayCertificate(scoped.cert, {
      ...options,
      relayPublicKey: scoped.relayPublicKey,
      creatorAccount: accountWithMetadata(BLOG, scoped.creatorPublicKey, scoped.cert)
    })).reason).toBe('missing-scope-grant');

    const wrongKey = await makeCertificate();
    expect((await verifyRelayCertificate(wrongKey.cert, {
      ...options,
      relayPublicKey: expired.relayPublicKey,
      creatorAccount: accountWithMetadata(BLOG, wrongKey.creatorPublicKey, wrongKey.cert)
    })).reason).toBe('wrong-delegate-key');
  });

  it('rejects a tampered signature, a mismatched hash and a rotated relay key', async () => {
    const fixture = await makeCertificate();
    const creator = accountWithMetadata(BLOG, fixture.creatorPublicKey, fixture.cert);
    const relay = accountWithMetadata(RELAY, fixture.relayPublicKey);
    const base = {
      blog: BLOG,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey,
      creatorAccount: creator,
      relayAccountObject: relay
    };

    const tampered = { ...fixture.cert, nonce: 'zyxwvutsrqponmlkjihgfedc' };
    expect((await verifyRelayCertificate(tampered, base)).reason).toBe('bad-creator-signature');

    expect((await verifyRelayCertificate(fixture.cert, {
      ...base,
      certHash: 'sha256:' + '0'.repeat(64)
    })).reason).toBe('cert-hash-mismatch');

    const rotated = accountWithMetadata(RELAY, expiredKey(fixture));
    expect((await verifyRelayCertificate(fixture.cert, {
      ...base,
      relayAccountObject: rotated
    })).reason).toBe('relay-authority-mismatch');
  });

  it('treats a blog write without relay metadata as revocation', async () => {
    const fixture = await makeCertificate();
    const creator = accountWithMetadata(BLOG, fixture.creatorPublicKey);
    expect(relayCertificateFromAccount(creator)).toBeNull();
    expect((await verifyRelayCertificate(null, {
      blog: BLOG,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey,
      creatorAccount: creator
    })).reason).toBe('malformed-certificate');
  });

  it('binds the certificate hash to the canonical certificate without sig', async () => {
    const fixture = await makeCertificate();
    const withoutSig = { ...fixture.cert } as Record<string, unknown>;
    delete withoutSig.sig;
    expect(await certificateHash(fixture.cert)).toBe(fixture.certHash);
    expect(delegationSigningPayload(fixture.cert)).toBe('banksia.vault.delegation.v1|' +
      (await import('../src/crypto.js')).canonicalJson(withoutSig));
  });

  it('preserves second-precision Z timestamps in the signed payload', async () => {
    const fixture = await makeCertificate();
    const now = Date.now();
    const unsigned = {
      ...fixture.cert,
      notBefore: new Date(now - 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
      notAfter: new Date(now + 90 * 86_400_000).toISOString().replace(/\.\d{3}Z$/, 'Z')
    } as RelayCertificate;
    delete unsigned.sig;
    const signed = { ...unsigned, sig: await signPostingPayload(delegationSigningPayload(unsigned), fixture.creatorWif) };
    const creator = accountWithMetadata(BLOG, fixture.creatorPublicKey, signed);
    const relay = accountWithMetadata(RELAY, fixture.relayPublicKey);
    const result = await verifyRelayCertificate(signed, {
      blog: BLOG,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey,
      creatorAccount: creator,
      relayAccountObject: relay
    });
    expect(result.ok).toBe(true);
  });

  it('rejects a cert signed by a different creator key', async () => {
    const fixture = await makeCertificate();
    const other = await makeCertificate();
    const creator = accountWithMetadata(BLOG, other.creatorPublicKey, fixture.cert);
    const relay = accountWithMetadata(RELAY, fixture.relayPublicKey);
    const result = await verifyRelayCertificate(fixture.cert, {
      blog: BLOG,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey,
      creatorAccount: creator,
      relayAccountObject: relay
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toBe('bad-creator-signature');
  });

  it('does not accept a self-signed delegation payload with the wrong prefix', async () => {
    const fixture = await makeCertificate();
    const creator = accountWithMetadata(BLOG, fixture.creatorPublicKey, fixture.cert);
    const broken = { ...fixture.cert };
    broken.sig = await signPostingPayload('banksia.vault.grant.v1|' + JSON.stringify({}), fixture.creatorWif);
    expect((await verifyRelayCertificate(broken, {
      blog: BLOG,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey,
      creatorAccount: creator
    })).reason).toBe('bad-creator-signature');
  });
});

function expiredKey (fixture: Awaited<ReturnType<typeof makeCertificate>>): string {
  return fixture.creatorPublicKey === fixture.relayPublicKey ? fixture.creatorPublicKey : 'STM1111111111111111111111111111111111111111';
}
