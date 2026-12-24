import { canonicalEntryBytes, type EntryV1 } from './entry'
import { leafHash, type HashAlgId } from './hash'

/** leaf_hash of an entry: H(alg_id ‖ 0x00 ‖ canonical(entry) ‖ 0x00 ‖ leaf_salt). */
export async function entryLeafHash(alg: HashAlgId, entry: EntryV1, leafSalt: Uint8Array): Promise<Uint8Array> {
  return leafHash(alg, canonicalEntryBytes(entry), leafSalt)
}
