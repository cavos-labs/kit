/**
 * A copy of what the page sent, made only of plain values. Structured clone
 * also delivers `new String("x")`, typed arrays of any width and the like,
 * which a check can read one way and the code that hashes them another.
 */
export function plain<T>(value: T): T {
  return copy(value) as T;
}

function copy(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  switch (typeof value) {
    case "string":
    case "number":
    case "bigint":
    case "boolean":
      return value;
    case "object":
      break;
    default:
      throw malformed();
  }
  if (Array.isArray(value)) return Array.from(value, copy);
  // By tag, not `instanceof`, which fails across realms.
  switch (Object.prototype.toString.call(value)) {
    case "[object Uint8Array]":
      return Uint8Array.from(value as Uint8Array);
    case "[object Object]": {
      const out: Record<string, unknown> = {};
      for (const [key, field] of Object.entries(value as object)) {
        if (key === "__proto__") throw malformed();
        out[key] = copy(field);
      }
      return out;
    }
    default:
      throw malformed();
  }
}

/** Bytes to sign. A list of numbers is not enough: each would be cut to 8 bits after it was read. */
export function bytes(value: unknown): Uint8Array {
  if (Object.prototype.toString.call(value) !== "[object Uint8Array]") throw malformed();
  return value as Uint8Array;
}

function malformed(): Error {
  return new Error("kit/vault: malformed request");
}
