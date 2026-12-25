/**
 * The signed evidence export (spec §4.6, §17.3; D44, D47, D48): one file, `departi-export/1`, that holds the person's
 * entry proofs for a period with what an accountant or an inspector needs to read them — a summary, the coverage
 * periods and the methodology statement — signed by Departi's export key.
 *
 * What each part proves, from weakest to strongest (§3.8, claims A–C):
 * - the export signature: Departi issued this file, unchanged since (claim A);
 * - each entry's leaf and chain: the entry has not changed since it was recorded (claim B);
 * - each entry's anchor (signed day record, RFC 3161 token, OpenTimestamps): the entry existed on that day (claim C).
 * The entries verify without the export signature (verifyProofFile reads this file as a proof file); the signature adds
 * only that the summary, the coverage and the statement are the ones Departi issued with them.
 *
 * The export ID is derived from the signed payload, never issued from a register: whoever holds the file can recompute
 * it, and Departi keeps nothing about exports (D44, "retain nothing, verify forever").
 *
 * Web Crypto only, like the rest of this package: the stand-alone verifier runs this file as is.
 */
import { canonicalBytes, type CanonicalValue } from './canonical'
import { ecdsaDerToRaw, fromBase64, SIG_ALG, spkiFingerprint, type KeysFile, type PublishedKey } from './daily-root'
import { type EntryProof } from './entry-proof'
import { digest } from './hash'
import { parseProofFile, reportLines, verifyProofFile, type VerifyReport } from './verify-export'
import type { Provenance } from './vocab'

export const EXPORT_SPEC = 'departi-export/1'
export const METHODOLOGY_VERSION = 'departi-methodology/1'

/** D48: plain language, in the file and on the page, unavoidable. The closing line is verbatim. */
export const METHODOLOGY_V1: readonly string[] = [
  'What was measured: the country (and, where a country’s rules use it, the first-level region) the phone was in. Never the location within a country: the phone resolves the country itself and sends only that.',
  'How: on iPhone, significant-location-change, visit and place events; on Android, low-frequency background location and place events.',
  'Accuracy: a position from cell towers can be kilometres off. Near a border the country can be wrong; such entries are marked border-ambiguous where the phone could tell.',
  'Coverage: the periods in which recording is known to have been live, known to have been off, or unknown are listed as they were recorded. A gap is shown, never filled.',
  'Provenance: every entry carries one. "tracked_attested": recorded by the app on a device whose app check passed at upload; "tracked": recorded by the app; "retrieved_thirdparty": fetched by Departi from a source the person cannot edit (a bank feed); "imported_thirdparty": from a file or source the person supplied; "corrected": recorded, then corrected by the person; "manual": entered by the person.',
  'An entry the app recorded is an observation. Every other entry is the person’s assertion: Departi recorded that the person said it, when they said it, unaltered. Departi did not observe it.',
  'A location the phone’s system reported as coming from software rather than from GPS, Wi-Fi or the mobile network is marked "mock" and never counts as attested.',
  'Corrections and withdrawals are entries of their own and are listed; nothing recorded is ever changed or removed in place.',
  'Each entry is hashed with a random salt; each day’s entries form a Merkle tree whose root Departi signs and has timestamped by a timestamping authority (RFC 3161) and by OpenTimestamps. The proof of each entry is in this file. It can be checked without Departi, with the published key history and the open-source verifier (github.com/Departi/departi-verify).',
  'This file computes no day counts and applies no tax rule.',
  'Departi does not certify presence. This is a contemporaneous record with disclosed methodology.',
]

export interface CoveragePeriod {
  /** null for a period not tied to one device */
  device_id: string | null
  state: 'known_live' | 'known_dead' | 'unknown'
  /** UTC instant. */
  from: string
  /** UTC instant; null while open. */
  to: string | null
}

export interface ExportSummary {
  entries: number
  by_provenance: Partial<Record<Provenance, number>>
  by_type: Record<string, number>
  /** Observations and assertions per country, by jurisdiction_country (entries without one are not counted). */
  by_country: { country: string; entries: number }[]
  not_yet_anchored: number
  first_observed_at: string | null
  last_observed_at: string | null
}

export interface ExportPayload {
  spec: typeof EXPORT_SPEC
  /** UTC instant. */
  issued_at: string
  /** The period asked for, on recorded_at (UTC days); null = open. */
  period: { from: string | null; to: string | null }
  methodology: { version: string; text: readonly string[] }
  summary: ExportSummary
  coverage: CoveragePeriod[]
  /** The key history as Departi published it when the file was made. A verifier uses its own copy. */
  keys: KeysFile
  proofs: EntryProof[]
}

export interface ExportSignature {
  alg: typeof SIG_ALG
  key_id: string
  key_fingerprint_sha256: string
  der_b64: string
}

export interface ExportFile extends ExportPayload {
  export_id: string
  signature: ExportSignature
}

/** The bytes the export key signs: the canonical payload (RFC 8785, restricted), without export_id and signature. */
export function exportPayloadBytes(p: ExportPayload): Uint8Array {
  const { spec, issued_at, period, methodology, summary, coverage, keys, proofs } = p
  return canonicalBytes({ spec, issued_at, period, methodology, summary, coverage, keys, proofs } as unknown as CanonicalValue)
}

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'

/** "DX-" + the first 80 bits of SHA-256(payload) in Crockford base32, in four groups of four: DX-7KQ2-M9XW-3TFA-0BRC. */
export async function exportIdOf(p: ExportPayload): Promise<string> {
  const h = await digest('sha-256', exportPayloadBytes(p))
  let bits = 0
  let acc = 0
  let out = ''
  for (let i = 0; i < 10; i++) {
    acc = (acc << 8) | (h[i] as number)
    bits += 8
    while (bits >= 5) {
      out += CROCKFORD[(acc >> (bits - 5)) & 31]
      bits -= 5
    }
    acc &= (1 << bits) - 1
  }
  return `DX-${out.slice(0, 4)}-${out.slice(4, 8)}-${out.slice(8, 12)}-${out.slice(12, 16)}`
}

export function summarise(proofs: readonly EntryProof[]): ExportSummary {
  const byProv: Partial<Record<Provenance, number>> = {}
  const byType: Record<string, number> = {}
  const byCountry = new Map<string, number>()
  let first: string | null = null
  let last: string | null = null
  let waiting = 0
  for (const p of proofs) {
    const e = p.entry
    byProv[e.provenance] = (byProv[e.provenance] ?? 0) + 1
    byType[e.entry_type] = (byType[e.entry_type] ?? 0) + 1
    if (e.jurisdiction_country) byCountry.set(e.jurisdiction_country, (byCountry.get(e.jurisdiction_country) ?? 0) + 1)
    if (first === null || e.observed_at < first) first = e.observed_at
    if (last === null || e.observed_at > last) last = e.observed_at
    if (p.anchors.length === 0) waiting++
  }
  return {
    entries: proofs.length,
    by_provenance: byProv,
    by_type: byType,
    by_country: [...byCountry].map(([country, entries]) => ({ country, entries })).sort((a, b) => b.entries - a.entries || a.country.localeCompare(b.country)),
    not_yet_anchored: waiting,
    first_observed_at: first,
    last_observed_at: last,
  }
}

export interface ExportCheck {
  ok: boolean
  export_id: string | null
  /** The export signature and what it covers (summary, coverage, statement). */
  signature_ok: boolean
  problems: string[]
  /** The entries, checked one by one as a proof file. */
  entries: VerifyReport
}

/** Key checks for an export signature: the key is in the given history, is an export key, was valid then, not revoked. */
function exportKeyProblems(sig: ExportSignature, key: PublishedKey | undefined, issuedAt: string): string[] {
  if (!key) return ['the export key is not in the key history']
  const out: string[] = []
  if (key.purpose !== 'export') out.push(`the key signing the export has purpose ${key.purpose}, not export`)
  if (sig.alg !== SIG_ALG || key.alg !== SIG_ALG) out.push('unsupported signature algorithm')
  if (key.fingerprint_sha256 !== sig.key_fingerprint_sha256) out.push('the export names another key fingerprint')
  if (key.events.some((e) => e.state === 'revoked')) out.push('the export key is revoked')
  if (new Date(issuedAt) < new Date(key.valid_from)) out.push('the export is dated before its key was valid')
  const retired = key.events.find((e) => e.state === 'retired')
  if (retired && new Date(issuedAt) > new Date(retired.at)) out.push('the export is dated after its key was retired')
  return out
}

/**
 * Check an export against a key history obtained separately (never the file's own copy, which a forger would fill).
 * The entries are checked whatever the signature's outcome, so a reader sees both.
 */
export async function verifyExportFile(file: ExportFile, keys: KeysFile): Promise<ExportCheck> {
  const problems: string[] = []
  const entries = await verifyProofFile(file, keys)
  if (file.spec !== EXPORT_SPEC) return { ok: false, export_id: null, signature_ok: false, problems: [`unknown spec ${String(file.spec)}`], entries }
  let id: string | null = null
  try {
    id = await exportIdOf(file)
  } catch (e) {
    problems.push(`the file is not canonical JSON: ${(e as Error).message}`)
  }
  if (id && id !== file.export_id) problems.push(`the export ID does not match its contents (the contents give ${id})`)
  const sig = file.signature
  const key = keys.keys.find((k) => k.key_id === sig?.key_id)
  if (!sig) problems.push('the file carries no export signature')
  else {
    problems.push(...exportKeyProblems(sig, key, file.issued_at))
    if (key && problems.length === 0) {
      const spki = fromBase64(key.public_key_spki_b64)
      if ((await spkiFingerprint(spki)) !== key.fingerprint_sha256) problems.push('the key history entry does not match its own public key')
      else {
        const pub = await crypto.subtle.importKey('spki', spki as Uint8Array<ArrayBuffer>, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
        // a malformed DER signature throws in ecdsaDerToRaw: that is a signature that does not verify
        const ok = await (async () =>
          crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, ecdsaDerToRaw(fromBase64(sig.der_b64)) as Uint8Array<ArrayBuffer>, exportPayloadBytes(file) as Uint8Array<ArrayBuffer>))().catch(() => false)
        if (!ok) problems.push('the export signature does not verify')
      }
    }
  }
  const signatureOk = problems.length === 0
  return { ok: signatureOk && entries.ok, export_id: id, signature_ok: signatureOk, problems, entries }
}

/** Is this parsed JSON an export (rather than a bare proof file)? */
export function isExportFile(v: unknown): v is ExportFile {
  return !!v && typeof v === 'object' && (v as { spec?: unknown }).spec === EXPORT_SPEC
}

/** The report as plain lines, for the CLI and the page alike: the export's own check, then each entry's. */
export function exportReportLines(c: ExportCheck): string[] {
  const entries = reportLines(c.entries)
  return [
    `Departi evidence export ${c.export_id ?? '(the ID cannot be computed)'}`,
    c.signature_ok
      ? 'Export signature: checks. Departi issued this file and it is unchanged since; the export ID matches its contents.'
      : `Export signature: does NOT check. ${c.problems.join('; ')}.`,
    ...entries.slice(0, -1),
    c.ok ? 'Result: the export signature and every anchored entry check.' : 'Result: at least one check FAILED (see above).',
  ]
}

/** Either file the verifier is given: a signed export (departi-export/1) or a bare proof file. */
export async function checkFileText(text: string, keys: KeysFile): Promise<{ ok: boolean; lines: string[] }> {
  const v = JSON.parse(text) as unknown
  if (isExportFile(v)) {
    const c = await verifyExportFile(v, keys)
    return { ok: c.ok, lines: exportReportLines(c) }
  }
  const r = await verifyProofFile(parseProofFile(text), keys)
  return { ok: r.ok, lines: reportLines(r) }
}
