/**
 * The signed export format (departi-export/1) on its own: the ID is computed from the contents, the export key's
 * signature covers everything but the ID and the signature, and the verifier refuses a changed file, a key of another
 * purpose, a revoked or retired key, or a key missing from the history it was given. Uses only this package, so it runs
 * in the public verifier repository. Every value here is made up.
 */
import { generateKeyPairSync, sign } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { KEYS_SPEC, SIG_ALG, spkiFingerprint, toBase64, type KeysFile, type PublishedKey } from '../daily-root'
import { checkFileText, EXPORT_SPEC, exportIdOf, exportPayloadBytes, exportReportLines, METHODOLOGY_V1, METHODOLOGY_VERSION, summarise, verifyExportFile, type ExportFile, type ExportPayload } from '../export-file'

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T

async function key(id: string, purpose: string) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const spki = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }))
  const published: PublishedKey = { key_id: id, alg: SIG_ALG, purpose, public_key_spki_b64: toBase64(spki), fingerprint_sha256: await spkiFingerprint(spki), valid_from: '2026-01-01T00:00:00.000Z', events: [{ state: 'active', at: '2026-01-01T00:00:00.000Z', reason: null }] }
  return { privateKey, published }
}

async function fixture() {
  const exp = await key('k-export', 'export')
  const other = await key('k-attest', 'attestation_result')
  const keys: KeysFile = { spec: KEYS_SPEC, keys: [exp.published, other.published] }
  const payload: ExportPayload = {
    spec: EXPORT_SPEC,
    issued_at: '2027-03-12T09:00:00.000Z',
    period: { from: '2027-01-01', to: '2027-03-11' },
    methodology: { version: METHODOLOGY_VERSION, text: METHODOLOGY_V1 },
    summary: summarise([]),
    coverage: [{ device_id: '0b9f1c2e-6a57-4d4e-9a51-2f0c3b1d7e01', state: 'known_live', from: '2027-01-01T00:00:00.000Z', to: null }],
    keys,
    proofs: [],
  }
  const signWith = (k: Awaited<ReturnType<typeof key>>, p: ExportPayload) => toBase64(new Uint8Array(sign('sha256', exportPayloadBytes(p), { key: k.privateKey, dsaEncoding: 'der' })))
  const file: ExportFile = { ...payload, export_id: await exportIdOf(payload), signature: { alg: SIG_ALG, key_id: 'k-export', key_fingerprint_sha256: exp.published.fingerprint_sha256, der_b64: signWith(exp, payload) } }
  return { file, keys, exp, other, signWith }
}

describe('departi-export/1', () => {
  it('the ID is DX- and 16 Crockford base32 characters of the payload hash, the same for the same contents', async () => {
    const { file } = await fixture()
    expect(file.export_id).toMatch(/^DX-[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}$/)
    expect(await exportIdOf(clone(file))).toBe(file.export_id)
    expect(await exportIdOf({ ...clone(file), issued_at: '2027-03-12T09:00:00.001Z' })).not.toBe(file.export_id)
  })

  it('checks with the separately obtained key history', async () => {
    const { file, keys } = await fixture()
    const v = await verifyExportFile(clone(file), keys)
    expect(v).toMatchObject({ ok: true, signature_ok: true, problems: [], export_id: file.export_id })
    const r = await checkFileText(JSON.stringify(file), keys)
    expect(r.ok).toBe(true)
    expect(r.lines[0]).toBe(`Departi evidence export ${file.export_id}`)
    expect(r.lines.at(-1)).toBe('Result: the export signature and every anchored entry check.')
  })

  it('a changed statement, coverage or period is caught, by the ID and by the signature', async () => {
    const { file, keys } = await fixture()
    for (const tamper of [(f: ExportFile) => void (f.methodology.text = ['Departi certifies presence.']), (f: ExportFile) => void (f.coverage = []), (f: ExportFile) => void (f.period.to = '2027-12-31')]) {
      const f = clone(file)
      tamper(f)
      const v = await verifyExportFile(f, keys)
      expect(v.ok).toBe(false)
      expect(v.problems[0]).toMatch(/^the export ID does not match its contents/)
      expect(exportReportLines(v)[1]).toMatch(/^Export signature: does NOT check/)
    }
  })

  it('a file changed and given its new ID still fails the signature', async () => {
    const { file, keys } = await fixture()
    const f = clone(file)
    f.summary.entries = 99
    f.export_id = await exportIdOf(f)
    expect((await verifyExportFile(f, keys)).problems).toEqual(['the export signature does not verify'])
  })

  it('a signature that is not DER is a signature that does not verify, never a crash', async () => {
    const { file, keys } = await fixture()
    const f = clone(file)
    f.signature.der_b64 = btoa('not a signature')
    expect((await verifyExportFile(f, keys)).problems).toEqual(['the export signature does not verify'])
  })

  it('refuses a key of another purpose, a revoked or retired key, and a key missing from the history', async () => {
    const { file, keys, other, signWith } = await fixture()
    const f = clone(file)
    f.signature = { ...f.signature, key_id: 'k-attest', key_fingerprint_sha256: other.published.fingerprint_sha256, der_b64: signWith(other, f) }
    expect((await verifyExportFile(f, keys)).problems).toEqual(['the key signing the export has purpose attestation_result, not export'])
    const revoked = clone(keys)
    revoked.keys[0]?.events.push({ state: 'revoked', at: '2027-04-01T00:00:00.000Z', reason: 'test' })
    expect((await verifyExportFile(clone(file), revoked)).problems).toEqual(['the export key is revoked'])
    const retired = clone(keys)
    retired.keys[0]?.events.push({ state: 'retired', at: '2027-02-01T00:00:00.000Z', reason: 'rotation' })
    expect((await verifyExportFile(clone(file), retired)).problems).toEqual(['the export is dated after its key was retired'])
    expect((await verifyExportFile(clone(file), { ...keys, keys: [other.published] })).problems).toEqual(['the export key is not in the key history'])
  })

  it('a bare proof file still goes through the entry check', async () => {
    const { keys } = await fixture()
    const r = await checkFileText(JSON.stringify({ proofs: [] }), keys)
    expect(r.lines[0]).toMatch(/^Departi entry proofs: 0 entries/)
  })
})
