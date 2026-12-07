import { describe, expect, it } from 'vitest'
import {
  MAX_DEVICES_PER_BLOG,
  MAX_REVOKED_PER_BLOG,
  readerDevicesForAccount,
  revokedReaderDevicesForAccount
} from '../src/devices.js'

const BLOG = 'ausbit.vsc'
const KEY_A = 'p256:' + 'A'.repeat(86)
const KEY_B = 'p256:' + 'B'.repeat(86)

function account (reader: Record<string, unknown>): Record<string, unknown> {
  return {
    name: 'alice',
    posting_json_metadata: JSON.stringify({ 'banksia.io': { reader } })
  }
}

describe('reader device registry', () => {
  it('reads active devices and filters revoked keys', () => {
    const value = account({
      v: 1,
      devices: { [BLOG]: [KEY_A, KEY_B] },
      revoked: { [BLOG]: [KEY_A] }
    })
    expect(revokedReaderDevicesForAccount(value, BLOG)).toEqual([KEY_A])
    expect(readerDevicesForAccount(value, BLOG)).toEqual([KEY_B])
  })

  it('falls back to no devices when metadata is missing or malformed', () => {
    expect(readerDevicesForAccount(null, BLOG)).toEqual([])
    expect(revokedReaderDevicesForAccount(null, BLOG)).toEqual([])
    expect(readerDevicesForAccount({ posting_json_metadata: '{broken' }, BLOG)).toEqual([])
    expect(readerDevicesForAccount(account({ v: 1, devices: { [BLOG]: ['nope', KEY_A, KEY_A] } }), BLOG))
      .toEqual([KEY_A])
  })

  it('caps both lists', () => {
    const devices = Array.from({ length: MAX_DEVICES_PER_BLOG + 2 }, (_, index) => 'p256:' + ('d' + index).padEnd(86, 'A'))
    const revoked = Array.from({ length: MAX_REVOKED_PER_BLOG + 2 }, (_, index) => 'p256:' + ('r' + index).padEnd(86, 'A'))
    const value = account({ v: 1, devices: { [BLOG]: devices }, revoked: { [BLOG]: revoked } })
    expect(readerDevicesForAccount(value, BLOG)).toHaveLength(MAX_DEVICES_PER_BLOG)
    expect(revokedReaderDevicesForAccount(value, BLOG)).toHaveLength(MAX_REVOKED_PER_BLOG)
  })
})
