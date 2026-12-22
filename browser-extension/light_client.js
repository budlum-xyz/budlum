// Copyright budlum-xyz (https://github.com/budlum-xyz)
// Licensed under PolyForm Shield License 1.0.0.
//
// The extension's light client. It holds an LDF trust (the lane sets of
// genesis, or of the checkpoint it followed last) and walks from it to the
// checkpoint a node proves names at. Every rule is in the wallet-core WASM
// (`BrowserHeaderFollower`): this file only fetches what it asks for.

// The walk takes one step per epoch the client was away, or one per deep lock
// (an hour) once it has an anchor. A node that keeps it busy for longer than
// this is left, and the trust reached so far is kept.
export const MAX_FOLLOW_STEPS = 2000;

// Send one JSON-RPC body and return the whole answer.
export async function rpcPost(endpoint, body, fetcher = fetch) {
  const response = await fetcher(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body
  });
  if (!response.ok) {
    throw new Error("RPC HTTP " + response.status + " from " + endpoint);
  }
  return response.json();
}

// Send one call and return its result; an error or an empty result throws.
export async function rpcCall(endpoint, method, params, fetcher = fetch) {
  const body = await rpcPost(
    endpoint,
    JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    fetcher
  );
  if (body.error) {
    throw new Error("RPC error from " + endpoint + ": " + (body.error.message || "unknown"));
  }
  if (!body.result) {
    throw new Error("RPC returned an empty " + method + " result from " + endpoint);
  }
  return body.result;
}

// Walk from `trustJson` to the checkpoint `endpoint` proves names at and put
// its registry root into `book`. Returns the trust to store, which is good
// even when `error` says the checkpoint was not reached, and the height to ask
// name proofs at.
export async function followChain(wasm, book, endpoint, trustJson, fetcher = fetch) {
  const module = await rpcCall(endpoint, "bud_getModuleProof", ["bns_v1"], fetcher);
  const follower = new wasm.BrowserHeaderFollower(trustJson, JSON.stringify(module));
  try {
    for (let step = 0; ; step++) {
      const body = follower.request();
      if (!body) {
        break;
      }
      if (step >= MAX_FOLLOW_STEPS) {
        throw new Error("the walk did not end after " + step + " steps");
      }
      follower.answer(JSON.stringify(await rpcPost(endpoint, body, fetcher)));
    }
    const height = Number(follower.trust_header(book));
    return { trust: follower.trust(), height, error: null };
  } catch (err) {
    return { trust: follower.trust(), height: null, error: String((err && err.message) || err) };
  }
}

// Why a trust the user pastes cannot be one, or null. The WASM decodes it
// strictly later; this refuses what is plainly something else.
export function trustRefusal(text) {
  let trust;
  try {
    trust = JSON.parse(text);
  } catch (err) {
    return "the trust is not JSON: " + err.message;
  }
  const root = /^(0x)?[0-9a-fA-F]{64}$/;
  if (!trust || typeof trust !== "object" || Array.isArray(trust)) {
    return "the trust must be a JSON object";
  }
  if (!root.test(trust.laneARoot) || !root.test(trust.laneBRoot)) {
    return "the trust needs a laneARoot and a laneBRoot of 64 hex characters";
  }
  if (!Number.isSafeInteger(trust.chainId) || !(trust.epochBlocks > 0)) {
    return "the trust needs a chainId and its epochBlocks";
  }
  return null;
}
