// Copyright budlum-xyz (https://github.com/budlum-xyz)
// Licensed under PolyForm Shield License 1.0.0.

const HEX32 = /^[0-9a-f]{64}$/;

// The object and key a viewer address names: `?object=<commitment>#<key>`.
// A key in the query is refused: a query is sent and logged, a fragment is
// not.
export function parseObjectView(search, hash) {
  const params = new URLSearchParams(search);
  if (params.has("key")) {
    return { ok: false, error: "a key belongs after the # of the address" };
  }
  const object = (params.get("object") ?? "").toLowerCase().replace(/^0x/, "");
  if (!HEX32.test(object)) {
    return { ok: false, error: "the address names no object" };
  }
  const key = hash.replace(/^#/, "").toLowerCase();
  if (key && !HEX32.test(key)) {
    return { ok: false, error: "the key is not 32 bytes in hex" };
  }
  return { ok: true, object, key: key || undefined };
}
