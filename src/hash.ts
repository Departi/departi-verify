/**
 * Leaf and chain hashing (contract Part 4, items 5–6; D41 algorithm agility).
 *
 *   leaf_hash  = H( utf8(alg_id) ‖ 0x00 ‖ canonical(entry) ‖ 0x00 ‖ leaf_salt )
 *   chain_hash = H( 0x02 ‖ prev_chain_hash ‖ leaf_hash )        — per user (ledger)
 *   genesis prev_chain_hash = digest-length zero bytes
 *
 * The 0x00 separators are unambiguous: RFC 8785 output never contains a raw NUL
 * (JSON escapes every control character) and alg ids are printable ASCII.
 * Interior Merkle nodes use the 0x01 prefix (merkle.ts) and chain links 0x02, so
 * no value of one kind can be presented as another.
 */

export const HASH_ALGS = {
  'sha-256': { webCrypto: 'SHA-256', bytes: 32 },
  'sha-384': { webCrypto: 'SHA-384', bytes: 48 },
  'sha-512': { webCrypto: 'SHA-512', bytes: 64 },
} as const
export type HashAlgId = keyof typeof HASH_ALGS

/** What every entry written today uses. Stored per entry, never assumed by position. */
export const DEFAULT_HASH_ALG: HashAlgId = 'sha-256'

export const LEAF_SALT_BYTES = 32

export function isHashAlgId(s: string): s is HashAlgId {
  return Object.hasOwn(HASH_ALGS, s)
}

export async function digest(alg: HashAlgId, data: Uint8Array): Promise<Uint8Array> {
  const buf = await crypto.subtle.digest(HASH_ALGS[alg].webCrypto, data as Uint8Array<ArrayBuffer>)
  return new Uint8Array(buf)
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

export function toHex(b: Uint8Array): string {
  let s = ''
  for (const x of b) s += x.toString(16).padStart(2, '0')
  return s
}

export function fromHex(hex: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(hex)) throw new Error('not lowercase hex')
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let d = 0
  for (let i = 0; i < a.length; i++) d |= (a[i] as number) ^ (b[i] as number)
  return d === 0
}

export function newLeafSalt(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(LEAF_SALT_BYTES))
}

const NUL = new Uint8Array([0x00])
const CHAIN_PREFIX = new Uint8Array([0x02])

export async function leafHash(
  alg: HashAlgId,
  canonicalUtf8: Uint8Array,
  leafSalt: Uint8Array,
): Promise<Uint8Array> {
  if (leafSalt.length !== LEAF_SALT_BYTES) {
    throw new Error(`leaf_salt must be ${LEAF_SALT_BYTES} bytes`)
  }
  const algBytes = new TextEncoder().encode(alg)
  return digest(alg, concatBytes(algBytes, NUL, canonicalUtf8, NUL, leafSalt))
}

export function genesisChainHash(alg: HashAlgId): Uint8Array {
  return new Uint8Array(HASH_ALGS[alg].bytes)
}

export async function chainHash(
  alg: HashAlgId,
  prevChainHash: Uint8Array,
  leaf: Uint8Array,
): Promise<Uint8Array> {
  return digest(alg, concatBytes(CHAIN_PREFIX, prevChainHash, leaf))
}

/** Recompute a ledger's chain from its leaf hashes, in seq order. Returns each link. */
export async function recomputeChain(
  links: readonly { alg: HashAlgId; leafHash: Uint8Array }[],
): Promise<Uint8Array[]> {
  const out: Uint8Array[] = []
  let prev: Uint8Array | null = null
  for (const l of links) {
    const p: Uint8Array = prev ?? genesisChainHash(l.alg)
    prev = await chainHash(l.alg, p, l.leafHash)
    out.push(prev)
  }
  return out
}
