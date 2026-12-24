/**
 * The stand-alone verifier's core (spec §4.6): checks a file of entry proofs, as GET /v1/evidence/proofs answers it,
 * against a key history obtained separately (the published departi-keys/1 file), with nothing else. Web Crypto only:
 * the same code runs in the CLI (Node) and in the offline HTML page, both built by verifier/build.mjs.
 *
 * The key history is passed separately on purpose: a proof file that carried its own keys could carry its own forger's
 * key. The verifier says which key history it used (by fingerprints) and whether the file's own copy matches it.
 */
import type { KeysFile } from './daily-root'
import { verifyEntryProof, type EntryProof } from './entry-proof'

export interface ProofFile {
  keys?: KeysFile
  proofs: EntryProof[]
}

export interface EntryResult {
  entry_id: string
  observed_at: string | null
  country: string | null
  ok: boolean
  anchored_days: string[]
  problems: string[]
}

export interface VerifyReport {
  ok: boolean
  entries: number
  verified: number
  not_yet_anchored: number
  failed: number
  key_fingerprints: string[]
  /** null when the file carries no keys of its own */
  file_keys_match: boolean | null
  results: EntryResult[]
}

const fingerprints = (k: KeysFile) => k.keys.map((x) => x.fingerprint_sha256).sort()

export function parseProofFile(text: string): ProofFile {
  const v = JSON.parse(text) as unknown
  if (!v || typeof v !== 'object' || !Array.isArray((v as ProofFile).proofs)) throw new Error('not a Departi proof file: no "proofs" list')
  return v as ProofFile
}

export function parseKeysFile(text: string): KeysFile {
  const v = JSON.parse(text) as unknown
  if (!v || typeof v !== 'object' || (v as KeysFile).spec !== 'departi-keys/1' || !Array.isArray((v as KeysFile).keys)) throw new Error('not a departi-keys/1 file')
  return v as KeysFile
}

export async function verifyProofFile(file: ProofFile, keys: KeysFile): Promise<VerifyReport> {
  const results: EntryResult[] = []
  for (const p of file.proofs) {
    const v = await verifyEntryProof(p, keys)
    const e = p.entry as { observed_at?: string; range_start?: string; jurisdiction_country?: string | null }
    results.push({ entry_id: p.entry_id, observed_at: e.observed_at ?? e.range_start ?? null, country: e.jurisdiction_country ?? null, ok: v.ok, anchored_days: v.anchored_days, problems: v.problems })
  }
  const notYet = results.filter((r) => !r.ok && r.problems.length === 1 && r.problems[0] === 'the entry has no anchor yet').length
  const verified = results.filter((r) => r.ok).length
  const failed = results.length - verified - notYet
  const own = file.keys ? JSON.stringify(fingerprints(file.keys)) === JSON.stringify(fingerprints(keys)) : null
  return { ok: failed === 0, entries: results.length, verified, not_yet_anchored: notYet, failed, key_fingerprints: fingerprints(keys), file_keys_match: own, results }
}

/** The report as plain lines, for the CLI and the page alike. */
export function reportLines(r: VerifyReport): string[] {
  const out = [
    `Departi entry proofs: ${r.entries} entries · ${r.verified} verified · ${r.not_yet_anchored} not yet anchored · ${r.failed} failed`,
    `Key history used: ${r.key_fingerprints.join(', ') || '(none)'}${r.file_keys_match === null ? '' : r.file_keys_match ? ' (the file carries the same keys)' : ' (the file carries DIFFERENT keys: the file was not believed)'}`,
  ]
  for (const x of r.results) {
    const head = `${x.ok ? 'OK  ' : x.problems[0] === 'the entry has no anchor yet' ? 'WAIT' : 'FAIL'} ${x.entry_id} ${x.observed_at ?? ''} ${x.country ?? ''}`.trimEnd()
    out.push(x.ok ? `${head} · anchored ${x.anchored_days.join(', ')}` : `${head} · ${x.problems.join('; ')}`)
  }
  out.push(r.ok ? 'Result: every anchored entry checks.' : 'Result: at least one entry does NOT check.')
  return out
}
