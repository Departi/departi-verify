/**
 * The evidence entry, version 1 — one flat shape for every entry type, so the
 * chain is homogeneous (§3.10) and every entry serializes the same field set.
 * A field a type does not use is present and null.
 *
 * `canonicalEntryV1()` is the exact object that is canonicalized and hashed.
 * docs/specs/evidence-canonical-serialization.md is its normative description.
 */
import { z } from 'zod'
import { canonicalBytes, type CanonicalValue } from './canonical'
import { HASH_ALGS, isHashAlgId } from './hash'
import {
  ACCURACY_CLASSES,
  AGGREGATORS,
  AUTHORIZATION_STATUSES,
  BANK_CHANNELS,
  BATTERY_OPTIMISATION_STATES,
  CHECK_IN_CHANNELS,
  ENTRY_TYPES,
  FIX_SOURCES,
  OBSERVATION_KINDS,
  PROVENANCE,
  RECONSTRUCTION_SOURCES,
  TRANSIT_MARKERS,
  WORK_CATEGORIES,
  WORKED,
  type EntryType,
} from './vocab'

export const ENTRY_SPEC_V1 = 'departi-entry/1'

const INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
/** Two or more decimals after a 1–3 digit integer part reads as a coordinate; a place label never carries one. */
const COORDINATE_RE = /[-+]?\d{1,3}[.,]\d{3,}/

/** UTC instant, millisecond precision, `Z` — exactly what Date.prototype.toISOString emits. */
export const instant = z
  .string()
  .regex(INSTANT_RE, 'UTC instant YYYY-MM-DDTHH:mm:ss.sssZ')
  .refine((s) => {
    const d = new Date(s)
    return !Number.isNaN(d.getTime()) && d.toISOString() === s
  }, 'not a real instant')

export const calendarDate = z
  .string()
  .regex(DATE_RE)
  .refine((s) => {
    const d = new Date(`${s}T00:00:00.000Z`)
    return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s
  }, 'not a real date')

export const uuid = z.string().regex(UUID_RE, 'lowercase UUID')
/** Device UTC offset in minutes, ±18 h. */
export const utcOffsetMin = z.number().int().min(-1080).max(1080)
export const country = z.string().regex(/^[A-Z]{2}$/, 'ISO 3166-1 alpha-2')
export const subdivision = z.string().regex(/^[A-Z]{2}-[A-Z0-9]{1,3}$/, 'ISO 3166-2')
export const placeLabel = z
  .string()
  .min(1)
  .max(64)
  .refine((s) => !COORDINATE_RE.test(s), 'a place label never carries coordinates')
export const token = z.string().regex(/^[a-z0-9_]{1,64}$/)

export const workLocation = z.strictObject({
  country,
  subdivision: subdivision.nullable(),
  place_label: placeLabel.nullable(),
})
export type WorkLocation = z.infer<typeof workLocation>

/** Every field of an entry. Server-set fields included: they are part of what is hashed. */
export const entryV1 = z.strictObject({
  entry_id: uuid,
  ledger_id: uuid,
  seq: z.number().int().min(1),
  client_uuid: uuid,
  entry_type: z.enum(ENTRY_TYPES),
  provenance: z.enum(PROVENANCE),
  device_id: uuid.nullable(),
  observed_at: instant,
  observed_utc_offset_min: utcOffsetMin,
  device_reported_at: instant,
  reported_utc_offset_min: utcOffsetMin,
  recorded_at: instant,
  ref_entry_id: uuid.nullable(),
  observation_kind: z.enum(OBSERVATION_KINDS).nullable(),
  jurisdiction_country: country.nullable(),
  jurisdiction_subdivision: subdivision.nullable(),
  from_country: country.nullable(),
  from_subdivision: subdivision.nullable(),
  to_country: country.nullable(),
  to_subdivision: subdivision.nullable(),
  left_at_or_after: instant.nullable(),
  arrived_at_or_before: instant.nullable(),
  transit_marker: z.enum(TRANSIT_MARKERS).nullable(),
  place_label: placeLabel.nullable(),
  accuracy_class: z.enum(ACCURACY_CLASSES).nullable(),
  fix_source: z.enum(FIX_SOURCES).nullable(),
  border_ambiguous: z.boolean().nullable(),
  range_start: instant.nullable(),
  range_end: instant.nullable(),
  work_date: calendarDate.nullable(),
  worked: z.enum(WORKED).nullable(),
  work_locations: z.array(workLocation).max(16).nullable(),
  work_category: z.enum(WORK_CATEGORIES).nullable(),
  duration_band: token.nullable(),
  reason: z.string().min(1).max(1000).nullable(),
  blob_id: uuid.nullable(),
  blob_hash: z.string().regex(/^[0-9a-f]+$/).nullable(),
  blob_hash_alg: z.string().nullable(),
  key_ref: z.string().min(1).max(256).nullable(),
  import_source: token.nullable(),
  alive: z.boolean().nullable(),
  last_fix_at: instant.nullable(),
  last_fix_country: country.nullable(),
  last_fix_subdivision: subdivision.nullable(),
  authorization_status: z.enum(AUTHORIZATION_STATUSES).nullable(),
  battery_optimisation: z.enum(BATTERY_OPTIMISATION_STATES).nullable(),
  check_in_channel: z.enum(CHECK_IN_CHANNELS).nullable(),
  attestation_result_id: uuid.nullable(),
  rule_version: z.string().min(1).max(128).nullable(),
  // v3 Part C (1 Nov 2026) — history builder and bank layer.
  reconstructed: z.boolean().nullable(),
  source: z.enum(RECONSTRUCTION_SOURCES).nullable(),
  tx_date: calendarDate.nullable(),
  tx_channel: z.enum(BANK_CHANNELS).nullable(),
  tx_id_hash: z.string().regex(/^[0-9a-f]+$/).nullable(),
  tx_id_hash_alg: z.string().nullable(),
  aggregator: z.enum(AGGREGATORS).nullable(),
})
export type EntryV1 = z.infer<typeof entryV1>
export type EntryField = keyof EntryV1

/** Fields the server sets; a client never sends them. */
export const SERVER_FIELDS = [
  'entry_id',
  'ledger_id',
  'seq',
  'provenance',
  'recorded_at',
  'attestation_result_id',
] as const satisfies readonly EntryField[]

/** Present on every entry. */
const COMMON: readonly EntryField[] = [
  'entry_id',
  'ledger_id',
  'seq',
  'client_uuid',
  'entry_type',
  'provenance',
  'observed_at',
  'observed_utc_offset_min',
  'device_reported_at',
  'reported_utc_offset_min',
  'recorded_at',
]

/** The fields that carry a value a correction can replace, per corrected type. */
export const VALUE_FIELDS: Partial<Record<EntryType, readonly EntryField[]>> = {
  observation: [
    'jurisdiction_country',
    'jurisdiction_subdivision',
    'from_country',
    'from_subdivision',
    'to_country',
    'to_subdivision',
    'left_at_or_after',
    'arrived_at_or_before',
    'transit_marker',
    'place_label',
    'range_start',
    'range_end',
  ],
  manual: [
    'jurisdiction_country',
    'jurisdiction_subdivision',
    'place_label',
    'transit_marker',
    'range_start',
    'range_end',
  ],
  import: ['jurisdiction_country', 'jurisdiction_subdivision', 'place_label', 'range_start', 'range_end'],
  binding: ['jurisdiction_country', 'jurisdiction_subdivision', 'place_label', 'range_start', 'range_end'],
  workday: ['work_date', 'worked', 'work_locations', 'work_category', 'duration_band'],
}

const ALL_VALUE_FIELDS = [...new Set(Object.values(VALUE_FIELDS).flat())] as EntryField[]

interface Shape {
  required: readonly EntryField[]
  optional: readonly EntryField[]
}

/** Which fields each type requires and allows; every other field must be null. */
export const SHAPES: Record<EntryType, Shape> = {
  observation: {
    required: ['device_id', 'observation_kind', 'accuracy_class', 'fix_source', 'border_ambiguous'],
    optional: [...(VALUE_FIELDS.observation ?? []), 'rule_version', 'attestation_result_id'],
  },
  check_in: {
    required: ['device_id', 'alive', 'check_in_channel', 'authorization_status', 'battery_optimisation'],
    optional: ['last_fix_at', 'last_fix_country', 'last_fix_subdivision', 'attestation_result_id'],
  },
  ratification: { required: ['ref_entry_id'], optional: ['device_id'] },
  correction: { required: ['ref_entry_id', 'reason'], optional: ['device_id', ...ALL_VALUE_FIELDS] },
  withdrawn: { required: ['ref_entry_id'], optional: ['device_id', 'reason'] },
  workday: {
    required: ['work_date', 'worked', 'work_locations'],
    optional: ['device_id', 'work_category', 'duration_band', 'rule_version'],
  },
  binding: {
    required: ['blob_id', 'blob_hash', 'blob_hash_alg', 'range_start', 'range_end'],
    optional: ['device_id', 'key_ref', 'jurisdiction_country', 'jurisdiction_subdivision', 'place_label'],
  },
  manual: {
    required: ['jurisdiction_country', 'range_start', 'range_end'],
    optional: ['device_id', 'jurisdiction_subdivision', 'place_label', 'transit_marker', 'rule_version'],
  },
  import: {
    required: ['import_source', 'jurisdiction_country', 'range_start', 'range_end', 'reconstructed'],
    optional: ['device_id', 'jurisdiction_subdivision', 'place_label', 'source'],
  },
  /** J8: names the manual stay (or ratified import) that counts on one local day; the one-day rule is the server's. */
  override: { required: ['ref_entry_id', 'range_start', 'range_end'], optional: ['device_id', 'reason'] },
  /** J8: the user's note on one local day (screen 45); the text is `reason`. The one-day rule is the server's. */
  note: { required: ['range_start', 'range_end', 'reason'], optional: ['device_id'] },
  /** Written by the bank layer only, never sent by a client. No amount, no merchant (§3.17). */
  bank_transaction: {
    required: ['tx_date', 'jurisdiction_country', 'tx_channel', 'tx_id_hash', 'tx_id_hash_alg', 'aggregator', 'reconstructed'],
    optional: ['jurisdiction_subdivision', 'source'],
  },
}

function subdivisionMatches(c: string | null, s: string | null): boolean {
  return s === null || (c !== null && s.startsWith(`${c}-`))
}

/** Shape rules beyond field formats. Returns problems; empty means valid. */
export function shapeProblems(e: EntryV1): string[] {
  const out: string[] = []
  const shape = SHAPES[e.entry_type]
  const allowed = new Set<EntryField>([...COMMON, ...shape.required, ...shape.optional])
  for (const f of shape.required) if (e[f] === null) out.push(`${f} is required for ${e.entry_type}`)
  for (const f of Object.keys(e) as EntryField[]) {
    if (!allowed.has(f) && e[f] !== null) out.push(`${f} is not allowed on ${e.entry_type}`)
  }

  if (e.entry_type === 'observation') {
    const k = e.observation_kind
    if (k === 'crossing') {
      for (const f of ['from_country', 'to_country', 'left_at_or_after', 'arrived_at_or_before'] as const) {
        if (e[f] === null) out.push(`${f} is required for a crossing`)
      }
      if (e.jurisdiction_country !== null) out.push('a crossing carries from/to, not jurisdiction')
    } else if (k !== null) {
      if (e.jurisdiction_country === null) out.push(`jurisdiction_country is required for ${k}`)
      for (const f of ['from_country', 'to_country', 'left_at_or_after', 'arrived_at_or_before'] as const) {
        if (e[f] !== null) out.push(`${f} is only for a crossing`)
      }
      if ((k === 'place_arrival' || k === 'place_departure') && e.place_label === null) {
        out.push(`place_label is required for ${k}`)
      }
    }
  }
  if (e.entry_type === 'workday') {
    if (e.worked === 'no' && e.work_category !== null) out.push('work_category is null when worked = no')
    if (e.worked !== 'no' && e.worked !== null && e.work_category === null) {
      out.push('work_category is required when worked is yes or partial')
    }
  }
  if (e.reconstructed !== null && e.reconstructed !== (e.source !== null)) {
    out.push(e.reconstructed ? 'a reconstructed entry names its source' : 'source is only for a reconstructed entry')
  }
  if (e.entry_type === 'import' && e.source === 'bank') out.push('source bank is only for a bank_transaction')
  if (e.entry_type === 'bank_transaction' && e.source !== null && e.source !== 'bank') {
    out.push('a bank_transaction\'s source is bank')
  }
  if (e.tx_id_hash_alg !== null) {
    if (!isHashAlgId(e.tx_id_hash_alg)) out.push('tx_id_hash_alg is not a known algorithm')
    else if (e.tx_id_hash !== null && e.tx_id_hash.length !== HASH_ALGS[e.tx_id_hash_alg].bytes * 2) {
      out.push('tx_id_hash length does not match tx_id_hash_alg')
    }
  }
  if (e.blob_hash_alg !== null) {
    if (!isHashAlgId(e.blob_hash_alg)) out.push('blob_hash_alg is not a known algorithm')
    else if (e.blob_hash !== null && e.blob_hash.length !== HASH_ALGS[e.blob_hash_alg].bytes * 2) {
      out.push('blob_hash length does not match blob_hash_alg')
    }
  }
  if (e.left_at_or_after !== null && e.arrived_at_or_before !== null && e.left_at_or_after > e.arrived_at_or_before) {
    out.push('left_at_or_after is after arrived_at_or_before')
  }
  if (e.range_start !== null && e.range_end !== null && e.range_start > e.range_end) {
    out.push('range_start is after range_end')
  }
  for (const [c, s] of [
    [e.jurisdiction_country, e.jurisdiction_subdivision],
    [e.from_country, e.from_subdivision],
    [e.to_country, e.to_subdivision],
    [e.last_fix_country, e.last_fix_subdivision],
  ] as const) {
    if (!subdivisionMatches(c, s)) out.push(`subdivision ${s} is not in country ${c}`)
  }
  for (const w of e.work_locations ?? []) {
    if (!subdivisionMatches(w.country, w.subdivision)) out.push(`subdivision ${w.subdivision} is not in ${w.country}`)
  }
  if (e.provenance === 'tracked_attested' && e.attestation_result_id === null) {
    out.push('tracked_attested needs an attestation result')
  }
  return out
}

/** Parse and shape-check. Throws with every problem listed. */
export function parseEntryV1(input: unknown): EntryV1 {
  const e = entryV1.parse(input)
  const problems = shapeProblems(e)
  if (problems.length > 0) throw new Error(`invalid entry: ${problems.join('; ')}`)
  return e
}

/** The object that is hashed: every v1 field plus `spec`. */
export function canonicalEntryV1(e: EntryV1): CanonicalValue {
  return { spec: ENTRY_SPEC_V1, ...e }
}

export function canonicalEntryBytes(e: EntryV1): Uint8Array {
  return canonicalBytes(canonicalEntryV1(e))
}
