import { describe, expect, it } from 'vitest'
import { revokedAccountsForBlog, isRevokedAccount } from '../src/revocations.js'

function account (revoked: unknown): Record<string, unknown> {
  return {
    name: 'alice',
    posting_json_metadata: JSON.stringify({
      'banksia.io': { blog: { vault: { v: 1, revoked } } }
    })
  }
}

describe('revokedAccountsForBlog', () => {
  it('reads and normalizes valid account names', () => {
    expect(revokedAccountsForBlog(account(['@Bob', 'bob', 'carol']))).toEqual(['bob', 'carol'])
  })

  it('ignores malformed metadata and invalid names', () => {
    expect(revokedAccountsForBlog(null)).toEqual([])
    expect(revokedAccountsForBlog({ name: 'alice', posting_json_metadata: '{broken' })).toEqual([])
    expect(revokedAccountsForBlog(account(['not a name', 42]))).toEqual([])
  })

  it('matches an account against a revoked set', () => {
    const set = new Set(['bob'])
    expect(isRevokedAccount({ name: 'Bob' }, set)).toBe(true)
    expect(isRevokedAccount({ name: 'carol' }, set)).toBe(false)
  })
})
