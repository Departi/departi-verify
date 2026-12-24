/**
 * The public daily-root record (D40): one per anchor batch, published
 * permanently so anyone can cross-check an export's anchor without our service
 * and without trusting us. Specified in docs/specs/evidence-anchor-publication.md.
 *
 * Holds bare hashes and the timestamp token only — never a leaf count (padding
 * exists to hide batch size), never anything about a user.
 *
 * The signature is Departi's (ECDSA P-256, D41) over the canonical serialization
 * (RFC 8785, restricted — canonical.ts) of `record`. It makes a copy of the file
 * attributable; the qualified timestamp, not the signature, is what dates the root.
 */
import { canonicalBytes, type CanonicalValue } from './canonical'
import { concatBytes, digest, toHex } from './hash'

export const DAILY_ROOT_SPEC = 'departi-daily-root/1'
export const KEYS_SPEC = 'departi-keys/1'
export const SIG_ALG = 'ecdsa-p256-sha256'

export interface DayTimestamp {
  /** RFC 3161 TSA the token came from. */
  tsa_url: string
  /** genTime from the token's TSTInfo, ISO 8601 UTC. */
  gen_time: string
  /** True only for an eIDAS qualified time stamp (Art. 41(2)). */
  qualified: boolean
  /** The TimeStampToken (CMS ContentInfo), DER, base64. Its messageImprint is the root itself, under hash_alg. */
  token_der_b64: string
}

export interface DayRecord {
  spec: typeof DAILY_ROOT_SPEC
  /** The UTC day whose recorded_at instants the batch covers. */
  date: string
  period_start: string
  period_end: string
  batch_id: string
  hash_alg: string
  tree_depth: number
  /** Hex. */
  root: string
  timestamps: DayTimestamp[]
  key_id: string
  /** SHA-256 of the signing key's SubjectPublicKeyInfo, hex. */
  key_fingerprint_sha256: string
}

export interface SignedDayRecord {
  record: DayRecord
  signature: { alg: typeof SIG_ALG; der_b64: string }
}

export function dayRecordPayload(record: DayRecord): Uint8Array {
  return canonicalBytes(record as unknown as CanonicalValue)
}

export interface PublishedKey {
  key_id: string
  alg: typeof SIG_ALG
  purpose: string
  public_key_spki_b64: string
  fingerprint_sha256: string
  valid_from: string
  /** Key history (§3.8): retired ≠ revoked. A retired key's old signatures stay valid. */
  events: { state: 'active' | 'retired' | 'revoked'; at: string; reason: string | null }[]
}

export interface KeysFile {
  spec: typeof KEYS_SPEC
  keys: PublishedKey[]
}

// ── base64 / DER helpers (Web Crypto only, so a browser verifier can use this file) ──

export function toBase64(b: Uint8Array): string {
  let s = ''
  for (const x of b) s += String.fromCharCode(x)
  return btoa(s)
}

export function fromBase64(s: string): Uint8Array {
  const bin = atob(s)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

/** ECDSA signature: DER SEQUENCE { r INTEGER, s INTEGER } → r ‖ s, each `size` bytes (Web Crypto's format). */
export function ecdsaDerToRaw(der: Uint8Array, size = 32): Uint8Array {
  let i = 0
  const expect = (tag: number) => {
    if (der[i++] !== tag) throw new Error('ECDSA signature is not DER')
  }
  const len = (): number => {
    const first = der[i++] as number
    if (first < 0x80) return first
    const n = first & 0x7f
    let v = 0
    for (let k = 0; k < n; k++) v = (v << 8) | (der[i++] as number)
    return v
  }
  expect(0x30)
  const total = len()
  if (i + total !== der.length) throw new Error('ECDSA signature has trailing bytes')
  const int = () => {
    expect(0x02)
    const l = len()
    let v = der.slice(i, i + l)
    i += l
    while (v.length > size && v[0] === 0) v = v.slice(1)
    if (v.length > size) throw new Error('ECDSA integer too long')
    const out = new Uint8Array(size)
    out.set(v, size - v.length)
    return out
  }
  return concatBytes(int(), int())
}

export async function spkiFingerprint(spki: Uint8Array): Promise<string> {
  return toHex(await digest('sha-256', spki))
}

/**
 * Verify a published day record's signature against a published key. Checks the
 * key named by the record is the one given, by fingerprint, and that the key was
 * active when the timestamp dated the root. Does not verify the TSA token's own
 * CMS signature (any RFC 3161 tool does that) — see the publication spec.
 */
export async function verifyDayRecord(signed: SignedDayRecord, key: PublishedKey): Promise<{ ok: boolean; problems: string[] }> {
  const problems: string[] = []
  const r = signed.record
  if (r.spec !== DAILY_ROOT_SPEC) problems.push(`unknown spec ${r.spec}`)
  if (signed.signature.alg !== SIG_ALG || key.alg !== SIG_ALG) problems.push('unsupported signature algorithm')
  if (r.key_id !== key.key_id) problems.push('record names a different key')
  const spki = fromBase64(key.public_key_spki_b64)
  if ((await spkiFingerprint(spki)) !== r.key_fingerprint_sha256 || key.fingerprint_sha256 !== r.key_fingerprint_sha256) {
    problems.push('key fingerprint does not match')
  }
  if (key.events.some((e) => e.state === 'revoked')) problems.push('key is revoked')
  const datedAt = r.timestamps[0]?.gen_time
  if (datedAt && new Date(datedAt) < new Date(key.valid_from)) problems.push('root is dated before the key was valid')
  if (problems.length) return { ok: false, problems }
  const pub = await crypto.subtle.importKey('spki', spki as Uint8Array<ArrayBuffer>, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    pub,
    ecdsaDerToRaw(fromBase64(signed.signature.der_b64)) as Uint8Array<ArrayBuffer>,
    dayRecordPayload(r) as Uint8Array<ArrayBuffer>,
  )
  if (!ok) problems.push('signature does not verify')
  return { ok, problems }
}

