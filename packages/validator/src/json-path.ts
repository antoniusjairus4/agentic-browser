export const ROOT_PATH = "$";

const IDENTIFIER_SEGMENT = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

/**
 * Builds a deterministic JSONPath string such as "$", "$.metadata.description",
 * "$.tools[0].name", or '$["unusual.key"]'.
 */
export function jsonPath(...segments: ReadonlyArray<string | number>): string {
  let path = ROOT_PATH;
  for (const segment of segments) {
    if (typeof segment === "number") {
      path += `[${String(segment)}]`;
    } else if (IDENTIFIER_SEGMENT.test(segment)) {
      path += `.${segment}`;
    } else {
      path += `[${JSON.stringify(segment)}]`;
    }
  }
  return path;
}
