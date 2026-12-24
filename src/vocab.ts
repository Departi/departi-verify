/**
 * The closed vocabularies of the evidence record (contract re-frozen 31 Oct 2026,
 * and again 1 Nov 2026 with amendments v3 Part C).
 * The personal-plane schema builds its Postgres enums from these arrays, so the
 * database, the API and the app can never disagree on a value.
 *
 * Adding a value is a new canonical-serialization version only if it changes how
 * an existing entry serializes — it does not; a new value is a new string.
 */

export const ENTRY_TYPES = [
  'observation',
  'ratification',
  'correction',
  'withdrawn',
  'check_in',
  'workday',
  'binding',
  'manual',
  'import',
  /** v3 Part C — one card-present or ATM transaction from a bank feed (§3.17). */
  'bank_transaction',
  /** J8 (11 Nov 2026, screens 45/52) — the user's statement counts over the recording on one local day; undone by `withdrawn`. */
  'override',
  /** J8 (13 Nov 2026, screen 45 "Or add a note") — the user's words about one local day, in `reason`; undone by `withdrawn`. */
  'note',
] as const
export type EntryType = (typeof ENTRY_TYPES)[number]

/**
 * Contract item 2 / STATUS addition 1, plus v3 Part C — six values, highest weight first.
 * `retrieved_thirdparty`: fetched by Departi directly from a source the user cannot
 * edit (a bank feed). `imported_thirdparty`: a file or on-device source the user supplied.
 */
export const PROVENANCE = [
  'tracked_attested',
  'tracked',
  'retrieved_thirdparty',
  'imported_thirdparty',
  'corrected',
  'manual',
] as const
export type Provenance = (typeof PROVENANCE)[number]

/** Derived from provenance (D42) — never stored independently. */
export const ASSERTION_KINDS = ['observation', 'assertion'] as const
export type AssertionKind = (typeof ASSERTION_KINDS)[number]

export const OBSERVATION_KINDS = ['presence', 'crossing', 'place_arrival', 'place_departure'] as const
export type ObservationKind = (typeof OBSERVATION_KINDS)[number]

/** Part 2 item 3 — airside / in-flight periods; `passing_through`: the user says a crossing was only transit (screen 30). */
export const TRANSIT_MARKERS = ['airside', 'in_flight', 'passing_through'] as const
export type TransitMarker = (typeof TRANSIT_MARKERS)[number]

/** Horizontal accuracy of the fix that resolved the jurisdiction, as a band. */
export const ACCURACY_CLASSES = ['lt_100m', 'lt_1km', 'lt_10km', 'ge_10km'] as const
export type AccuracyClass = (typeof ACCURACY_CLASSES)[number]

/**
 * Part 3 — fix source (GPS / Wi-Fi / cell). `mock` (24 Dec 2026, addendum 2026-12-23 item 1): the OS says the fix came
 * from software, not the radio (Android `Location.isMock()`, iOS `CLLocationSourceInformation.isSimulatedBySoftware`).
 * A new value, not a new version (canonical serialization §1).
 */
export const FIX_SOURCES = ['gps', 'wifi', 'cell', 'mock'] as const
export type FixSource = (typeof FIX_SOURCES)[number]

/** Part 2 item 5 — workday entry. */
export const WORKED = ['yes', 'no', 'partial'] as const
export type Worked = (typeof WORKED)[number]

export const WORK_CATEGORIES = ['office', 'telework', 'assignment', 'training', 'travel'] as const
export type WorkCategory = (typeof WORK_CATEGORIES)[number]

/** Part 3 — liveness answer: authorization status. */
export const AUTHORIZATION_STATUSES = [
  'always',
  'when_in_use',
  'denied',
  'restricted',
  'not_determined',
] as const
export type AuthorizationStatus = (typeof AUTHORIZATION_STATUSES)[number]

/** Part 3 — liveness answer: battery-optimisation state. */
export const BATTERY_OPTIMISATION_STATES = ['unrestricted', 'optimised', 'restricted', 'unknown'] as const
export type BatteryOptimisationState = (typeof BATTERY_OPTIMISATION_STATES)[number]

/** How a check-in reached us: the daily silent push, Android's WorkManager heartbeat, or an app open. */
export const CHECK_IN_CHANNELS = ['silent_push', 'workmanager', 'app_open'] as const
export type CheckInChannel = (typeof CHECK_IN_CHANNELS)[number]

/** Part 7 — blob purposes. */
export const BLOB_PURPOSES = ['evidence', 'vault', 'case'] as const
export type BlobPurpose = (typeof BLOB_PURPOSES)[number]

/** D23 — coverage timeline states. */
export const COVERAGE_STATES = ['known_live', 'known_dead', 'unknown'] as const
export type CoverageState = (typeof COVERAGE_STATES)[number]

/** §3.9 — corroboration is derived from bindings, never stored. Named here so the export uses one vocabulary. */
export const CORROBORATION_STATES = ['corroborated', 'uncorroborated', 'contested'] as const
export type CorroborationState = (typeof CORROBORATION_STATES)[number]

/** Key management — retirement and revocation are distinct states (§3.8). */
export const SIGNING_KEY_STATES = ['active', 'retired', 'revoked'] as const
export type SigningKeyState = (typeof SIGNING_KEY_STATES)[number]

/** D35/Part 1 — two store apps on one core. */
export const APPS = ['departi', 'frontier'] as const
export type App = (typeof APPS)[number]

export const PLATFORMS = ['ios', 'android'] as const
export type Platform = (typeof PLATFORMS)[number]

/** §6.1 / Part 7 — the three-state account lifecycle. */
export const ACCOUNT_STATES = ['active', 'dormant', 'purged'] as const
export type AccountState = (typeof ACCOUNT_STATES)[number]

/** v3 Part C — where a reconstructed entry came from (history builder, §3.16). */
export const RECONSTRUCTION_SOURCES = ['timeline', 'photos', 'calendar', 'document', 'bank'] as const
export type ReconstructionSource = (typeof RECONSTRUCTION_SOURCES)[number]

/** v3 Part B — the only transactions that count as presence. Online purchases are never stored. */
export const BANK_CHANNELS = ['card_present', 'atm'] as const
export type BankChannel = (typeof BANK_CHANNELS)[number]

/** v3 Part B — one aggregator per region behind one bank layer. */
export const AGGREGATORS = ['enable_banking', 'plaid'] as const
export type Aggregator = (typeof AGGREGATORS)[number]

/** v3 Part B — "history only" disconnects after the one-time pull; "ongoing" refreshes weekly. */
export const BANK_SCOPES = ['history_only', 'ongoing'] as const
export type BankScope = (typeof BANK_SCOPES)[number]
