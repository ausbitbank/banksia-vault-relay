import { PrivateKey } from 'hive-tx';
import { base64UrlEncode, canonicalJson, sha256Hex } from '../src/crypto.js';
import { delegationSigningPayload, certificateHash, type RelayCertificate } from '../src/certificate.js';
import { signPostingPayload } from '../src/signing.js';

export const BLOG = 'alice';
export const RELAY = 'alice-relay';
export const READER = 'bob';

export interface KeyPairFixture {
  privateKey: CryptoKey;
  publicKey: string;
  privateJwk: JsonWebKey;
}

export async function makeReaderKeyPair (): Promise<KeyPairFixture> {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  ) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  return {
    privateKey: pair.privateKey,
    publicKey: 'p256:' + base64UrlEncode(raw),
    privateJwk
  };
}

export interface CertFixture {
  cert: RelayCertificate;
  certHash: string;
  creatorWif: string;
  creatorPublicKey: string;
  relayWif: string;
  relayPublicKey: string;
}

export async function makeCertificate (options: {
  blog?: string;
  relayAccount?: string;
  notBefore?: string;
  notAfter?: string;
  scope?: string[];
  now?: number;
} = {}): Promise<CertFixture> {
  const creator = PrivateKey.randomKey();
  const relay = PrivateKey.randomKey();
  const creatorWif = creator.toString();
  const relayWif = relay.toString();
  const creatorPublicKey = creator.createPublic().toString();
  const relayPublicKey = relay.createPublic().toString();
  const now = options.now ?? Date.now();
  const cert: RelayCertificate = {
    v: 1,
    id: 'banksia.vault.delegate',
    blog: options.blog ?? BLOG,
    delegate_account: options.relayAccount ?? RELAY,
    delegate: relayPublicKey,
    scope: options.scope ?? ['grant', 'bulletin'],
    notBefore: options.notBefore ?? new Date(now - 60_000).toISOString(),
    notAfter: options.notAfter ?? new Date(now + 90 * 24 * 60 * 60 * 1000).toISOString(),
    nonce: 'abcdefghijklmnopqrstuvwx'
  };
  cert.sig = await signPostingPayload(delegationSigningPayload(cert), creatorWif);
  return {
    cert,
    certHash: await certificateHash(cert),
    creatorWif,
    creatorPublicKey,
    relayWif,
    relayPublicKey
  };
}

export function accountWithMetadata (name: string, key: string, cert?: RelayCertificate): Record<string, unknown> {
  const metadata = {
    'banksia.io': {
      blog: {
        vault: {
          v: 1,
          enabled: true,
          product: `${BLOG}/membership`,
          container: 'banksia-vault',
          price: '5.000 HBD',
          recurrence: 730,
          executions: 12,
          ...(cert ? { relay: cert } : {})
        }
      }
    }
  };
  return {
    name,
    posting: { key_auths: [[key, 1]], account_auths: [] },
    posting_json_metadata: JSON.stringify(metadata)
  };
}

export function productPost (overrides: Record<string, unknown> = {}, planOverrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    author: BLOG,
    permlink: 'membership',
    parent_author: '',
    parent_permlink: 'membership',
    json_metadata: JSON.stringify({
      content_type: 'product',
      version: 0.1,
      currency: 'HIVE:HBD',
      price: 5,
      subscription: 1,
      subscription_recurrence: 730,
      status: 1,
      tags: ['membership', 'vault'],
      banksia_vault_product: {
        v: 1,
        plan: 'member',
        container: 'banksia-vault',
        archive: 'all',
        executions: 12,
        ...planOverrides
      }
    }),
    ...overrides
  };
}

export function paymentRow (options: {
  readerKey: string;
  txid?: string;
  timestamp?: string;
  index?: number;
  amount?: string;
  to?: string;
  product?: string;
  type?: string;
  remaining?: number;
}): unknown[] {
  const type = options.type ?? 'transfer';
  const body: Record<string, unknown> = {
    from: READER,
    to: options.to ?? BLOG,
    amount: options.amount ?? '5.000 HBD',
    memo: JSON.stringify({
      product: options.product ?? `${BLOG}/membership`,
      quantity: 1,
      banksia: {
        v: 1,
        plan: 'member',
        reader_key: options.readerKey,
        sub: 'subscription-id-123456',
        gift_for: null
      }
    })
  };
  if (type === 'fill_recurrent_transfer') body.remaining_executions = options.remaining ?? 11;
  return [
    options.index ?? 1,
    {
      op: [type, body],
      timestamp: options.timestamp ?? new Date().toISOString(),
      trx_id: options.txid ?? 'a'.repeat(40)
    }
  ];
}

export async function manifestHash (bulletin: unknown): Promise<string> {
  return 'sha256:' + await sha256Hex(canonicalJson(bulletin));
}
