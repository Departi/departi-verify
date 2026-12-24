/**
 * The stand-alone verifier, end to end on a synthetic anchor day: entries → salted leaves → a padded tree → a signed day
 * record → entry proofs → verifyProofFile. Uses only this package, so the same file runs in the public verifier
 * repository. Every value here is made up: the entry is the published test vector with new ids.
 */
import { generateKeyPairSync, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { DAILY_ROOT_SPEC, KEYS_SPEC, SIG_ALG, dayRecordPayload, spkiFingerprint, toBase64, type DayRecord, type KeysFile, type SignedDayRecord } from '../daily-root'
import { parseEntryV1, type EntryV1 } from '../entry'
import { ENTRY_PROOF_SPEC, type EntryProof } from '../entry-proof'
import { concatBytes, toHex } from '../hash'
import { entryLeafHash } from '../leaf'
import { buildPaddedTree, inclusionProof } from '../merkle'
import { parseKeysFile, parseProofFile, reportLines, verifyProofFile, type ProofFile } from '../verify-export'

const vector = JSON.parse(readFileSync(new URL('../../test-vectors/entry-v1-observation.json', import.meta.url), 'utf8')) as { entry: unknown }

const OTS_MAGIC = [0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94]
const otsFile = (digest: Uint8Array) => concatBytes(new Uint8Array(OTS_MAGIC), new Uint8Array([0x01, 0x08]), digest, new Uint8Array([0xf0, 0x10]))

async function makeKey(keyId: string, revoked = false) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const spki = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }))
  const fp = await spkiFingerprint(spki)
  const published: KeysFile['keys'][number] = {
    key_id: keyId,
    alg: SIG_ALG,
    purpose: 'daily_roots',
    public_key_spki_b64: toBase64(spki),
    fingerprint_sha256: fp,
    valid_from: '2026-01-01T00:00:00.000Z',
    events: [{ state: 'active', at: '2026-01-01T00:00:00.000Z', reason: null }, ...(revoked ? [{ state: 'revoked' as const, at: '2026-12-01T00:00:00.000Z', reason: 'test' }] : [])],
  }
  return { privateKey, published, fp }
}

async function fixture() {
  const base = parseEntryV1(vector.entry)
  const entries: EntryV1[] = [1, 2, 3].map((i) => ({ ...base, entry_id: `0b9f1c2e-6a57-4d4e-9a51-2f0c3b1d7e0${i}`, seq: i }))
  const salts = entries.map(() => crypto.getRandomValues(new Uint8Array(32)))
  const leaves = await Promise.all(entries.map((e, i) => entryLeafHash('sha-256', e, salts[i] as Uint8Array)))
  const tree = await buildPaddedTree('sha-256', leaves, 20)
  const keyId = '3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c'
  const key = await makeKey(keyId)
  const record: DayRecord = {
    spec: DAILY_ROOT_SPEC,
    date: '2026-11-02',
    period_start: '2026-11-02T00:00:00.000Z',
    period_end: '2026-11-03T00:00:00.000Z',
    batch_id: '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d',
    hash_alg: 'sha-256',
    tree_depth: 20,
    root: toHex(tree.root),
    timestamps: [],
    key_id: keyId,
    key_fingerprint_sha256: key.fp,
  }
  const dayRecord: SignedDayRecord = { record, signature: { alg: SIG_ALG, der_b64: toBase64(new Uint8Array(sign('sha256', dayRecordPayload(record), { key: key.privateKey, dsaEncoding: 'der' }))) } }
  const keys: KeysFile = { spec: KEYS_SPEC, keys: [key.published] }
  const proofs: EntryProof[] = entries.map((e, i) => ({
    spec: ENTRY_PROOF_SPEC,
    entry_id: e.entry_id,
    hash_alg: 'sha-256',
    entry: e,
    leaf_salt_b64: toBase64(salts[i] as Uint8Array),
    leaf_hash: toHex(leaves[i] as Uint8Array),
    anchors: [
      {
        day_record: dayRecord,
        leaf_position: tree.leafPositions[i] as number,
        siblings: inclusionProof('sha-256', 20, tree.nodes, tree.leafPositions[i] as number).siblings.map(toHex),
        ots_b64: toBase64(otsFile(tree.root)),
      },
    ],
  }))
  return { file: { keys, proofs } as ProofFile, keys }
}

/** A deep copy through JSON, as the file would travel. */
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T

describe('the stand-alone verifier', () => {
  it('verifies every entry of a well-formed file, and says the file carries the same keys', async () => {
    const { file, keys } = await fixture()
    const r = await verifyProofFile(parseProofFile(JSON.stringify(file)), parseKeysFile(JSON.stringify(keys)))
    expect(r).toMatchObject({ ok: true, entries: 3, verified: 3, not_yet_anchored: 0, failed: 0, file_keys_match: true })
    expect(r.results.every((x) => x.anchored_days.join() === '2026-11-02')).toBe(true)
    expect(reportLines(r).at(-1)).toBe('Result: every anchored entry checks.')
  })

  it('names the one entry whose salt was changed, and only that one', async () => {
    const { file, keys } = await fixture()
    const bad = copy(file)
    const p = bad.proofs[1] as EntryProof
    p.leaf_salt_b64 = toBase64(new Uint8Array(32))
    const r = await verifyProofFile(bad, keys)
    expect(r).toMatchObject({ ok: false, verified: 2, failed: 1 })
    expect(r.results[1]).toMatchObject({ entry_id: p.entry_id, ok: false })
    expect(r.results[1]?.problems).toContain('the entry and its salt do not hash to the leaf')
    expect(reportLines(r).some((l) => l.startsWith(`FAIL ${p.entry_id}`))).toBe(true)
  })

  it('catches an entry whose country was changed after anchoring', async () => {
    const { file, keys } = await fixture()
    const bad = copy(file)
    ;(bad.proofs[0] as EntryProof).entry.jurisdiction_country = 'FR'
    const r = await verifyProofFile(bad, keys)
    expect(r.results[0]?.problems).toContain('the entry and its salt do not hash to the leaf')
  })

  it('catches a leaf re-hashed to match a changed entry: the Merkle path no longer leads to the root', async () => {
    const { file, keys } = await fixture()
    const bad = copy(file)
    const p = bad.proofs[0] as EntryProof
    p.entry.jurisdiction_country = 'FR'
    const salt = Uint8Array.from(atob(p.leaf_salt_b64), (c) => c.charCodeAt(0))
    p.leaf_hash = toHex(await entryLeafHash('sha-256', parseEntryV1(p.entry), salt))
    const r = await verifyProofFile(bad, keys)
    expect(r.results[0]?.problems).toEqual(["anchor 2026-11-02: the Merkle path does not lead to the day's root"])
  })

  it('catches a changed sibling, a changed root, and an OpenTimestamps file over another digest', async () => {
    const { file, keys } = await fixture()
    const sib = copy(file)
    const a = (sib.proofs[0] as EntryProof).anchors[0]
    if (!a) throw new Error('fixture has an anchor')
    a.siblings[3] = '00'.repeat(32)
    expect((await verifyProofFile(sib, keys)).results[0]?.problems).toContain("anchor 2026-11-02: the Merkle path does not lead to the day's root")

    const root = copy(file)
    const b = (root.proofs[0] as EntryProof).anchors[0]
    if (!b) throw new Error('fixture has an anchor')
    b.day_record.record.root = 'ff'.repeat(32)
    expect((await verifyProofFile(root, keys)).results[0]?.problems).toContain('anchor 2026-11-02: signature does not verify')

    const ots = copy(file)
    const c = (ots.proofs[0] as EntryProof).anchors[0]
    if (!c) throw new Error('fixture has an anchor')
    c.ots_b64 = toBase64(otsFile(new Uint8Array(32)))
    expect((await verifyProofFile(ots, keys)).results[0]?.problems).toContain('anchor 2026-11-02: the OpenTimestamps file is over another digest')
  })

  it('believes the key history given, not the one the file carries', async () => {
    const { file } = await fixture()
    const other = await makeKey('3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c')
    const r = await verifyProofFile(file, { spec: KEYS_SPEC, keys: [other.published] })
    expect(r).toMatchObject({ ok: false, verified: 0, failed: 3, file_keys_match: false })
    expect(r.results[0]?.problems).toContain('anchor 2026-11-02: key fingerprint does not match')
    expect(reportLines(r)[1]).toContain('the file carries DIFFERENT keys')
  })

  it('refuses a day signed by a revoked key, or by a key not in the history', async () => {
    const { file, keys } = await fixture()
    const k = keys.keys[0]
    if (!k) throw new Error('fixture has a key')
    const revoked: KeysFile = { spec: KEYS_SPEC, keys: [{ ...k, events: [...k.events, { state: 'revoked', at: '2026-12-01T00:00:00.000Z', reason: 'test' }] }] }
    expect((await verifyProofFile(file, revoked)).results[0]?.problems).toContain('anchor 2026-11-02: key is revoked')
    expect((await verifyProofFile(file, { spec: KEYS_SPEC, keys: [] })).results[0]?.problems).toContain('anchor 2026-11-02: the signing key is not in the key history')
  })

  it('counts an entry with no anchor yet as waiting, not failed', async () => {
    const { file, keys } = await fixture()
    const wait = copy(file)
    ;(wait.proofs[2] as EntryProof).anchors = []
    const r = await verifyProofFile(wait, keys)
    expect(r).toMatchObject({ ok: true, verified: 2, not_yet_anchored: 1, failed: 0 })
    expect(reportLines(r).some((l) => l.startsWith('WAIT'))).toBe(true)
  })

  it('refuses files that are not proof or key files', () => {
    expect(() => parseProofFile('{"entries": []}')).toThrow(/no "proofs" list/)
    expect(() => parseKeysFile('{"spec": "something-else", "keys": []}')).toThrow(/departi-keys\/1/)
    expect(() => parseProofFile('not json')).toThrow()
  })
})
