/**
 * Canonical JSON — RFC 8785 (JSON Canonicalization Scheme), restricted.
 *
 * The restriction makes the output reproducible by any JCS implementation and
 * removes the parts of JCS that are hard to get identical across languages:
 *  - numbers are safe integers only (no floats, no exponent forms);
 *  - strings must be well-formed UTF-16 (a lone surrogate is refused, never escaped);
 *  - `undefined`, functions, symbols, bigint, Date and other objects are refused.
 *
 * Within the restriction the output is byte-identical to RFC 8785: object members
 * sorted by UTF-16 code units, no whitespace, JSON string escaping as in
 * ECMAScript JSON.stringify (which RFC 8785 adopts). Encoded as UTF-8 by the caller.
 *
 * Specified for third parties in docs/specs/evidence-canonical-serialization.md.
 */

export type CanonicalValue =
  | null
  | boolean
  | number
  | string
  | readonly CanonicalValue[]
  | { readonly [key: string]: CanonicalValue }

export class CanonicalizationError extends Error {
  constructor(
    message: string,
    readonly path: string,
  ) {
    super(`${message} at ${path}`)
    this.name = 'CanonicalizationError'
  }
}

function assertWellFormed(s: string, path: string): void {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1)
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new CanonicalizationError('lone high surrogate', path)
      }
      i++
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new CanonicalizationError('lone low surrogate', path)
    }
  }
}

function serialize(value: unknown, path: string): string {
  if (value === null) return 'null'
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false'
    case 'number':
      if (!Number.isSafeInteger(value)) {
        throw new CanonicalizationError(`number ${String(value)} is not a safe integer`, path)
      }
      // String(-0) === "0", as RFC 8785 requires.
      return String(value)
    case 'string':
      assertWellFormed(value, path)
      return JSON.stringify(value)
    case 'object': {
      if (Array.isArray(value)) {
        return `[${value.map((v, i) => serialize(v, `${path}[${i}]`)).join(',')}]`
      }
      const proto = Object.getPrototypeOf(value) as unknown
      if (proto !== Object.prototype && proto !== null) {
        throw new CanonicalizationError('only plain objects are allowed', path)
      }
      const obj = value as Record<string, unknown>
      // Default sort compares UTF-16 code units — exactly RFC 8785 §3.2.3.
      const keys = Object.keys(obj).sort()
      const members = keys.map((k) => {
        assertWellFormed(k, `${path}.${k}`)
        return `${JSON.stringify(k)}:${serialize(obj[k], `${path}.${k}`)}`
      })
      return `{${members.join(',')}}`
    }
    default:
      throw new CanonicalizationError(`type ${typeof value} is not allowed`, path)
  }
}

/** The canonical JSON text of `value`. */
export function canonicalize(value: CanonicalValue): string {
  return serialize(value, '$')
}

/** The canonical JSON of `value`, UTF-8 encoded. */
export function canonicalBytes(value: CanonicalValue): Uint8Array {
  return new TextEncoder().encode(canonicalize(value))
}
