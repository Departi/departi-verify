import { generateKeyPairSync, sign } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { ecdsaDerToRaw, fromBase64, toBase64 } from '../daily-root'

describe('daily-root helpers', () => {
  it('base64 round-trips every byte value', () => {
    const all = Uint8Array.from({ length: 256 }, (_, i) => i)
    expect(fromBase64(toBase64(all))).toEqual(all)
  })

  it('DER ECDSA signatures convert to the raw form Web Crypto verifies — including r or s with a leading zero byte', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
    const spki = publicKey.export({ format: 'der', type: 'spki' })
    const key = await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    for (let i = 0; i < 64; i++) {
      const msg = new TextEncoder().encode(`message ${i}`)
      const der = new Uint8Array(sign('sha256', msg, { key: privateKey, dsaEncoding: 'der' }))
      const raw = ecdsaDerToRaw(der)
      expect(raw).toHaveLength(64)
      expect(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, raw as Uint8Array<ArrayBuffer>, msg)).toBe(true)
    }
  })

  it('refuses a signature that is not DER', () => {
    expect(() => ecdsaDerToRaw(new Uint8Array(64))).toThrow(/not DER/)
  })
})
