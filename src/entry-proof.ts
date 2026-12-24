/**
 * One entry's proof (spec §4.6, the signed evidence export): everything needed to show, without Departi, that the entry
 * existed unchanged on the day it was anchored.
 *
 * 1. Its leaf: the entry's canonical body and its salt hash to the stored leaf (evidence-canonical-serialization.md §4).
 * 2. Per anchor, its Merkle path: the leaf folds up to the day's root.
 * 3. That root is in the day record Departi signed and published (departi-daily-root/1), signed by a key in the public
 *    key history (departi-keys/1). The record carries the RFC 3161 token over the root.
 * 4. Optionally the day's OpenTimestamps proof: its file is over the same root (the header digest is checked here; the
 *    Bitcoin attestation is checked with any OpenTimestamps client).
 *
 * Web Crypto only, no Node API: the stand-alone verifier and an offline HTML page use this file as is. The RFC 3161
 * token's own CMS signature is checked by any RFC 3161 tool (openssl ts -verify), as the publication spec says.
 */
import { verifyDayRecord, fromBase64, type KeysFile, type SignedDayRecord } from './daily-root'
import { entryV1, type EntryV1 } from './entry'
import { bytesEqual, fromHex, isHashAlgId, toHex } from './hash'
import { entryLeafHash } from './leaf'
import { rootFromProof } from './merkle'

export const ENTRY_PROOF_SPEC = 'departi-entry-proof/1'

export interface EntryAnchor {
  day_record: SignedDayRecord
  leaf_position: number
  /** The Merkle path from the leaf up, hex. */
  siblings: string[]
  /** The day's detached .ots file, base64, when the day has one. */
  ots_b64?: string
}

export interface EntryProof {
  spec: typeof ENTRY_PROOF_SPEC
  entry_id: string
  hash_alg: string
  entry: EntryV1
  leaf_salt_b64: string
  /** Hex. */
  leaf_hash: string
  anchors: EntryAnchor[]
}

export interface EntryProofCheck {
  ok: boolean
  /** The days whose anchor checked, in the order given. */
  anchored_days: string[]
  problems: string[]
}

const OTS_MAGIC = new Uint8Array([
  0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84,
  0xe8, 0x92, 0x94,
])

/** The digest a detached .ots file is over, when it is a sha-256 file of major version 1; null otherwise. */
export function otsFileDigest(file: Uint8Array): Uint8Array | null {
  const h = OTS_MAGIC.length
  if (file.length < h + 2 + 32 || !bytesEqual(file.slice(0, h), OTS_MAGIC)) return null
  if (file[h] !== 0x01 || file[h + 1] !== 0x08) return null
  return file.slice(h + 2, h + 2 + 32)
}

export async function verifyEntryProof(p: EntryProof, keys: KeysFile): Promise<EntryProofCheck> {
  const problems: string[] = []
  const anchored: string[] = []
  if (p.spec !== ENTRY_PROOF_SPEC) return { ok: false, anchored_days: [], problems: [`unknown spec ${String(p.spec)}`] }
  if (!isHashAlgId(p.hash_alg)) return { ok: false, anchored_days: [], problems: [`unknown hash algorithm ${p.hash_alg}`] }
  const alg = p.hash_alg
  const parsed = entryV1.safeParse(p.entry)
  if (!parsed.success) return { ok: false, anchored_days: [], problems: ['the entry is not a valid entry/1 body'] }
  const leaf = await entryLeafHash(alg, parsed.data, fromBase64(p.leaf_salt_b64))
  if (toHex(leaf) !== p.leaf_hash.toLowerCase()) problems.push('the entry and its salt do not hash to the leaf')
  if (p.anchors.length === 0) problems.push('the entry has no anchor yet')
  for (const a of p.anchors) {
    const r = a.day_record.record
    const at = `anchor ${r.date}`
    const before = problems.length
    if (r.hash_alg !== alg) problems.push(`${at}: the day uses ${r.hash_alg}, the entry ${alg}`)
    else {
      const root = await rootFromProof(leaf, { alg, depth: r.tree_depth, leafPosition: a.leaf_position, siblings: a.siblings.map(fromHex) })
      if (toHex(root) !== r.root.toLowerCase()) problems.push(`${at}: the Merkle path does not lead to the day's root`)
    }
    const key = keys.keys.find((k) => k.key_id === r.key_id)
    if (!key) problems.push(`${at}: the signing key is not in the key history`)
    else {
      const v = await verifyDayRecord(a.day_record, key)
      for (const x of v.problems) problems.push(`${at}: ${x}`)
    }
    if (a.ots_b64 !== undefined) {
      const d = otsFileDigest(fromBase64(a.ots_b64))
      if (!d) problems.push(`${at}: the OpenTimestamps file is not a sha-256 proof`)
      else if (toHex(d) !== r.root.toLowerCase()) problems.push(`${at}: the OpenTimestamps file is over another digest`)
    }
    if (problems.length === before) anchored.push(r.date)
  }
  return { ok: problems.length === 0, anchored_days: anchored, problems }
}
