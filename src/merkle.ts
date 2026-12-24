/**
 * Anchor batches: a Merkle tree of fixed depth over leaf hashes (D39, STATUS
 * additions 2–3, RFC 4998 reduced hash trees).
 *
 *   node = H( 0x01 ‖ left ‖ right )
 *
 * Every batch is a tree of exactly ANCHOR_TREE_DEPTH levels, whatever its leaf
 * count, so no proof reveals batch size. The real leaves form a subtree of depth
 * k = ceil(log2 n), padded to 2^k with random leaves and shuffled; the subtree
 * sits in a random slot of the full tree; every sibling above it is a random
 * value. A random value is indistinguishable from the root of a subtree of
 * digests, so a verifier sees D siblings and a leaf index that are independent
 * of the batch size. Every node — leaves, padding, interior, and the padding
 * siblings above the subtree — is returned so the anchor job stores the full
 * tree (STATUS addition 2: proofs stay reconstructable after any leaf is purged).
 */
import { concatBytes, digest, HASH_ALGS, type HashAlgId } from './hash'

export const ANCHOR_TREE_DEPTH = 20
const NODE_PREFIX = new Uint8Array([0x01])

export type RandomBytes = (n: number) => Uint8Array
const cryptoRandom: RandomBytes = (n) => crypto.getRandomValues(new Uint8Array(n))

export async function nodeHash(alg: HashAlgId, left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
  return digest(alg, concatBytes(NODE_PREFIX, left, right))
}

/** Uniform integer in [0, max) from random bytes, by rejection. */
function randomBelow(max: number, rnd: RandomBytes): number {
  if (max <= 1) return 0
  const limit = Math.floor(0x1_0000_0000 / max) * max
  for (;;) {
    const b = rnd(4)
    const v = (((b[0] as number) << 24) | ((b[1] as number) << 16) | ((b[2] as number) << 8) | (b[3] as number)) >>> 0
    if (v < limit) return v % max
  }
}

export interface StoredNode {
  /** 0 = leaves, depth = root. */
  level: number
  /** Global position at that level, 0 … 2^(depth−level) − 1. */
  position: number
  hash: Uint8Array
  /** Random padding: a padding leaf, or a random sibling above the real subtree. */
  padding: boolean
}

export interface PaddedTree {
  alg: HashAlgId
  depth: number
  root: Uint8Array
  /** Leaf position of each input leaf, in input order. */
  leafPositions: number[]
  nodes: StoredNode[]
}

export async function buildPaddedTree(
  alg: HashAlgId,
  leaves: readonly Uint8Array[],
  depth: number = ANCHOR_TREE_DEPTH,
  rnd: RandomBytes = cryptoRandom,
): Promise<PaddedTree> {
  const n = leaves.length
  if (n === 0) throw new Error('an anchor batch needs at least one leaf')
  const size = HASH_ALGS[alg].bytes
  for (const l of leaves) if (l.length !== size) throw new Error(`leaf is not a ${alg} digest`)
  const k = n === 1 ? 0 : Math.ceil(Math.log2(n))
  if (k > depth) throw new Error(`${n} leaves do not fit a depth-${depth} tree`)

  const sub = 2 ** k
  const slot = randomBelow(2 ** (depth - k), rnd)
  const base = slot * sub

  // Shuffle the 2^k leaf positions; the real leaves take the first n of them.
  const order = Array.from({ length: sub }, (_, i) => i)
  for (let i = sub - 1; i > 0; i--) {
    const j = randomBelow(i + 1, rnd)
    ;[order[i], order[j]] = [order[j] as number, order[i] as number]
  }

  const nodes: StoredNode[] = []
  let level = new Map<number, Uint8Array>()
  const leafPositions: number[] = []
  for (let i = 0; i < sub; i++) {
    const pos = base + (order[i] as number)
    const real = i < n
    const hash = real ? (leaves[i] as Uint8Array) : rnd(size)
    if (real) leafPositions.push(pos)
    level.set(pos, hash)
    nodes.push({ level: 0, position: pos, hash, padding: !real })
  }

  for (let j = 0; j < k; j++) {
    const next = new Map<number, Uint8Array>()
    const start = base >> j
    for (let p = start; p < start + (sub >> j); p += 2) {
      const h = await nodeHash(alg, level.get(p) as Uint8Array, level.get(p + 1) as Uint8Array)
      next.set(p >> 1, h)
      nodes.push({ level: j + 1, position: p >> 1, hash: h, padding: false })
    }
    level = next
  }

  let pos = base >> k
  let cur = level.get(pos) as Uint8Array
  for (let j = k; j < depth; j++) {
    const sib = rnd(size)
    nodes.push({ level: j, position: pos ^ 1, hash: sib, padding: true })
    cur = pos % 2 === 0 ? await nodeHash(alg, cur, sib) : await nodeHash(alg, sib, cur)
    pos >>= 1
    nodes.push({ level: j + 1, position: pos, hash: cur, padding: false })
  }

  return { alg, depth, root: cur, leafPositions, nodes }
}

export interface InclusionProof {
  alg: HashAlgId
  depth: number
  leafPosition: number
  /** Sibling hashes from the leaf level upward; length = depth. */
  siblings: Uint8Array[]
}

/** The reduced hash tree for one leaf, from stored nodes. */
export function inclusionProof(
  alg: HashAlgId,
  depth: number,
  nodes: readonly Pick<StoredNode, 'level' | 'position' | 'hash'>[],
  leafPosition: number,
): InclusionProof {
  const at = new Map<string, Uint8Array>()
  for (const n of nodes) at.set(`${n.level}:${n.position}`, n.hash)
  const siblings: Uint8Array[] = []
  let pos = leafPosition
  for (let j = 0; j < depth; j++) {
    const s = at.get(`${j}:${pos ^ 1}`)
    if (!s) throw new Error(`missing node level ${j} position ${pos ^ 1}`)
    siblings.push(s)
    pos >>= 1
  }
  return { alg, depth, leafPosition, siblings }
}

/** Fold a proof back to the root it implies. */
export async function rootFromProof(leaf: Uint8Array, proof: InclusionProof): Promise<Uint8Array> {
  if (proof.siblings.length !== proof.depth) throw new Error('proof length is not the tree depth')
  let cur = leaf
  let pos = proof.leafPosition
  for (const s of proof.siblings) {
    cur = pos % 2 === 0 ? await nodeHash(proof.alg, cur, s) : await nodeHash(proof.alg, s, cur)
    pos >>= 1
  }
  return cur
}
