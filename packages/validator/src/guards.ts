/**
 * Prototype-safe type guards and property accessors for untrusted JSON values.
 * Never mutates inputs and never reads inherited Object.prototype properties.
 */

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === null || proto === Object.prototype;
}

export function hasOwn(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

export function getOwn(obj: Record<string, unknown>, key: string): unknown {
  return hasOwn(obj, key) ? obj[key] : undefined;
}

export interface ByteLimitCheck {
  exceeded: boolean;
  /** Exact UTF-8 byte length, or a guaranteed lower bound when huge inputs short-circuit. */
  byteLength: number;
}

/**
 * Checks whether a string's UTF-8 byte length exceeds `maxBytes`.
 * Because every JS UTF-16 code unit encodes to >= 1 UTF-8 byte, any string with
 * `text.length > maxBytes` is guaranteed to exceed `maxBytes` without allocating
 * a multi-megabyte Uint8Array.
 */
export function checkUtf8ByteLimit(text: string, maxBytes: number): ByteLimitCheck {
  if (text.length > maxBytes * 4) {
    return { exceeded: true, byteLength: text.length };
  }
  const byteLength = new TextEncoder().encode(text).byteLength;
  return { exceeded: byteLength > maxBytes, byteLength };
}
