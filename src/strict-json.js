/**
 * Checks on JSON that `JSON.parse` cannot make: it keeps the last of two
 * members with the same name and says nothing, and it turns every number into
 * a double. A v0.2 Checkpoint is constrained on both counts (spec §6.3), so
 * that every implementation derives the same body bytes from it.
 *
 * Offending places are named by JSON Pointer (RFC 6901). A pointer is made safe
 * to print: a member name comes from untrusted input, so it is escaped to
 * printable ASCII and cut to a bounded length.
 */

const MAX_SEGMENT = 64;
const MAX_POINTER = 200;

/** A pointer through untrusted input can be as deep as the input: cut it to a bounded length. */
const clip = (pointer) => (pointer.length > MAX_POINTER ? pointer.slice(0, MAX_POINTER) + "..." : pointer);

/** One JSON Pointer segment, safe to print on a single line. */
function segment(name) {
  const text = String(name).replace(/~/g, "~0").replace(/\//g, "~1");
  // JSON.stringify escapes quotes, backslashes and control characters; the rest of non-ASCII is escaped here.
  const ascii = JSON.stringify(text).slice(1, -1).replace(/[^\x20-\x7e]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
  return ascii.length > MAX_SEGMENT ? ascii.slice(0, MAX_SEGMENT) + "..." : ascii;
}

/**
 * Calls `onRepeat(pointer)` for each member name that is repeated within one
 * object of `text`, in document order, where `pointer` is a JSON Pointer to the
 * repeated member. Stops as soon as `onRepeat` returns true.
 *
 * `text` MUST be JSON that `JSON.parse` already accepted: this scans the
 * structure and does not validate it. Names are compared after their escapes
 * are decoded, so `"a"` and `"\u0061"` are the same name. The scan keeps its
 * own stack, so deep nesting in untrusted input cannot overflow the call stack.
 */
function scanRepeatedMemberNames(text, onRepeat) {
  if (typeof text !== "string") throw new TypeError("repeated member names are found in JSON text: a string is required");
  const stack = []; // one frame per open object or array
  const pointer = (name) =>
    clip("/" + [...stack.slice(0, -1).map((f) => segment(f.names ? f.key : f.index)), segment(name)].join("/"));
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "{") stack.push({ names: new Set(), key: null, expectName: true });
    else if (c === "[") stack.push({ names: null, index: 0 });
    else if (c === "}" || c === "]") stack.pop();
    else if (c === ",") {
      const top = stack[stack.length - 1];
      if (top?.names) top.expectName = true;
      else if (top) top.index++;
    } else if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const top = stack[stack.length - 1];
      if (top?.names && top.expectName) {
        const name = JSON.parse(text.slice(i, j + 1));
        if (top.names.has(name) && onRepeat(pointer(name), stack.length, name)) return;
        top.names.add(name);
        top.key = name;
        top.expectName = false;
      }
      i = j;
    }
    // Whitespace, ":" and the characters of numbers and literals need no action.
  }
}

/**
 * The first member name that is repeated within one object of `text`, as a
 * JSON Pointer to the repeated member, or null when no object repeats a name.
 * `text` MUST be JSON that `JSON.parse` already accepted.
 */
export function firstRepeatedMemberName(text) {
  let found = null;
  scanRepeatedMemberNames(text, (pointer) => ((found = pointer), true));
  return found;
}

/**
 * Whether the top-level object of `text` writes the member `name` more than
 * once. `text` MUST be JSON that `JSON.parse` already accepted.
 */
export function repeatsTopLevelMember(text, name) {
  let found = false;
  scanRepeatedMemberNames(text, (_pointer, depth, repeated) => (found = depth === 1 && repeated === name));
  return found;
}

/**
 * The first number inside `value` that is not an integer with absolute value
 * below 2^53, as a JSON Pointer, or null when there is none. Infinity, which is
 * what `JSON.parse` makes of a literal such as 1e400, is such a number.
 */
export function firstNonIntegerNumber(value) {
  // Depth-first in document order, on an explicit stack: the value is untrusted and may nest deeply.
  const stack = [{ value, path: "" }];
  while (stack.length > 0) {
    const { value: v, path } = stack.pop();
    if (typeof v === "number") {
      if (!Number.isSafeInteger(v)) return clip(path || "/");
    } else if (Array.isArray(v)) {
      for (let i = v.length - 1; i >= 0; i--) stack.push({ value: v[i], path: `${path}/${i}` });
    } else if (v !== null && typeof v === "object") {
      const keys = Object.keys(v);
      for (let i = keys.length - 1; i >= 0; i--) stack.push({ value: v[keys[i]], path: `${path}/${segment(keys[i])}` });
    }
  }
  return null;
}
