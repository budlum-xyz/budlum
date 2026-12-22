// Copyright budlum-xyz (https://github.com/budlum-xyz)
// Licensed under PolyForm Shield License 1.0.0.

import test from "node:test";
import assert from "node:assert/strict";
import {
  isValidLabel,
  parseBnsHost,
  detectConfusableBudName,
  confusableRefusal,
} from "./bns_host.js";
import {
  parsePaymentRequestUri,
  encodePaymentRequestUri,
  formatPaymentPrompt,
} from "./payment_uri.js";
import { followChain, trustRefusal } from "./light_client.js";

test("rejects punycode and RFC 5891 R-LDH homograph labels", () => {
  assert.equal(isValidLabel("xn--pypal-4ve", 3), false);
  assert.equal(isValidLabel("ab--cd", 3), false);
  assert.equal(parseBnsHost("xn--pypal-4ve.bud").ok, false);
  assert.equal(parseBnsHost("xn--pypal-4ve.budlum.xyz").ok, false);
  assert.equal(parseBnsHost("pay.xn--pypal-4ve.bud").ok, false);

  // Legitimate single internal hyphen remains valid.
  assert.equal(isValidLabel("my-shop", 3), true);
  assert.equal(parseBnsHost("my-shop.bud").ok, true);
  assert.equal(parseBnsHost("pay.my-shop.bud").ok, true);
  // Reserved labels remain rejected.
  assert.equal(parseBnsHost("api.budlum.xyz").ok, false);
});

test("detects confusable ASCII .bud lookalikes and allows exact matches", () => {
  const known = ["paypal.bud", "google.bud", "market.bud", "budlum.bud", "wall.bud", "dao.bud"];
  assert.equal(detectConfusableBudName("paypal.bud", known), null);
  assert.equal(detectConfusableBudName("coffee.bud", known), null);

  const w1 = detectConfusableBudName("paypa1.bud", known);
  assert.equal(w1?.similarTo, "paypal.bud");
  assert.equal(w1?.reason, "visual_skeleton_match");

  const w2 = detectConfusableBudName("g00gle.bud", known);
  assert.equal(w2?.similarTo, "google.bud");

  const w3 = detectConfusableBudName("rnarket.bud", known);
  assert.equal(w3?.similarTo, "market.bud");

  const w4 = detectConfusableBudName("vvall.bud", known);
  assert.equal(w4?.similarTo, "wall.bud");

  const w5 = detectConfusableBudName("clao.bud", known);
  assert.equal(w5?.similarTo, "dao.bud");

  const w6 = detectConfusableBudName("pay-pal.bud", known);
  assert.equal(w6?.similarTo, "paypal.bud");

  const w7 = detectConfusableBudName("budlun.bud", known);
  assert.equal(w7?.similarTo, "budlum.bud");
  assert.equal(w7?.reason, "near_edit_distance");

  // Spoofing reserved protocol names (e.g. faucet.bud -> fauc3t.bud) must also warn.
  const w8 = detectConfusableBudName("fauc3t.bud", ["faucet.bud"]);
  assert.equal(w8?.similarTo, "faucet.bud");
  assert.equal(w8?.reason, "visual_skeleton_match");
});

test("canonical budlum:pay/v1 URI roundtrip and fail-closed rejections", () => {
  const asset = "22".repeat(32);
  const invoice = "33".repeat(32);
  const recipient = "11".repeat(32);
  const req = {
    version: 1,
    recipient,
    targetDomain: 2n,
    targetAssetId: asset,
    targetAmount: 100000000n,
    invoiceDigest: invoice,
    deadlineUnixSecs: 1800000000n,
    callbackRef: "pos-term-7",
  };
  const encoded = encodePaymentRequestUri(req);
  assert.ok(encoded.ok, encoded.reason);
  assert.ok(encoded.uri.startsWith("budlum:pay/v1?amount=100000000&"));

  const decoded = parsePaymentRequestUri(encoded.uri);
  assert.ok(decoded.ok, decoded.reason);
  assert.deepEqual(decoded.value, req);

  // Non-canonical key order must fail closed.
  const reordered = `budlum:pay/v1?domain=2&amount=100000000&asset=${asset}&deadline=1800000000&invoice=${invoice}&recipient=${recipient}`;
  assert.equal(parsePaymentRequestUri(reordered).ok, false);

  // Duplicate key, unknown key, zero recipient, zero domain, u128 overflow, traversal callback all fail closed.
  assert.equal(parsePaymentRequestUri(`${encoded.uri}&domain=2`).ok, false);
  assert.equal(parsePaymentRequestUri(`${encoded.uri}&evil=1`).ok, false);
  assert.equal(encodePaymentRequestUri({ ...req, recipient: "00".repeat(32) }).ok, false);
  assert.equal(encodePaymentRequestUri({ ...req, targetDomain: 0n }).ok, false);
  assert.equal(encodePaymentRequestUri({ ...req, targetDomain: 1n << 32n }).ok, false);
  assert.equal(encodePaymentRequestUri({ ...req, deadlineUnixSecs: 0n }).ok, false);
  assert.equal(encodePaymentRequestUri({ ...req, targetAmount: 0n }).ok, false);
  assert.equal(encodePaymentRequestUri({ ...req, targetAmount: 1n << 128n }).ok, false);
  assert.equal(encodePaymentRequestUri({ ...req, callbackRef: "../escape" }).ok, false);
  // A callback cannot smuggle a second recipient or any byte the decoder refuses.
  for (const bad of [`x&recipient=${"ee".repeat(32)}`, "a=b", "a?b", "a#b", "a%26b", "a b", "terminal-\u00e9"]) {
    assert.equal(encodePaymentRequestUri({ ...req, callbackRef: bad }).ok, false, bad);
  }
  assert.equal(parsePaymentRequestUri("javascript:alert(1)").ok, false);

  // User-facing payment prompt hides raw network/domain names in primary headline.
  const prompt = formatPaymentPrompt(decoded.value, "USDC");
  assert.equal(prompt.ok, true);
  assert.equal(prompt.headline, "100000000 USDC");
  assert.equal(prompt.headline.includes("domain"), false);
  assert.equal(prompt.advancedDetails.targetDomain, "2");
});

test("the resolver refuses a lookalike of a trusted or reserved name and resolves an exact one", () => {
  const trusted = ["paypal.bud"];
  const refused = confusableRefusal("paypa1.bud", "paypa1", trusted);
  assert.equal(refused?.similarTo, "paypal.bud");
  const reserved = confusableRefusal("budlurn.bud", "budlurn", trusted);
  assert.equal(reserved?.similarTo, "budlum.bud");
  assert.equal(confusableRefusal("paypal.bud", "paypal", trusted), null);
  assert.equal(confusableRefusal("coffee.bud", "coffee", "not a list"), null);
});

// A follower that asks for two proofs and gives a header at height 20, the
// way the WASM one does; `refuse` makes it refuse the answer to that step.
function fakeWasm(refuse = -1) {
  return {
    BrowserHeaderFollower: class {
      constructor(trust, module) {
        this.seen = [];
        this.start = trust;
        this.module = JSON.parse(module);
      }
      request() {
        return this.seen.length < 2 ? JSON.stringify({ step: this.seen.length }) : undefined;
      }
      answer(text) {
        if (this.seen.length === refuse) {
          throw new Error("refused");
        }
        this.seen.push(JSON.parse(text));
      }
      trust() {
        return this.start + "+" + this.seen.length;
      }
      trust_header(book) {
        book.push(this.module.height);
        return BigInt(this.module.height);
      }
    },
  };
}

function fakeNode(posted) {
  return async (_endpoint, { body }) => {
    posted.push(JSON.parse(body));
    const result = posted.length === 1 ? { height: 20 } : null;
    return { ok: true, json: async () => ({ jsonrpc: "2.0", id: 1, result }) };
  };
}

test("the light client sends what the follower asks for and keeps the trust it reached", async () => {
  const posted = [];
  const book = [];
  const walked = await followChain(fakeWasm(), book, "http://node", "T", fakeNode(posted));
  assert.deepEqual(walked, { trust: "T+2", height: 20, error: null });
  assert.deepEqual(book, [20]);
  assert.equal(posted[0].method, "bud_getModuleProof");
  assert.deepEqual(posted[0].params, ["bns_v1"]);
  assert.deepEqual(posted.slice(1), [{ step: 0 }, { step: 1 }]);
});

test("a refused step gives no header and still keeps the steps before it", async () => {
  const book = [];
  const walked = await followChain(fakeWasm(1), book, "http://node", "T", fakeNode([]));
  assert.equal(walked.height, null);
  assert.equal(walked.trust, "T+1");
  assert.match(walked.error, /refused/);
  assert.deepEqual(book, []);
});

test("the popup refuses a trust that names no lane sets or no epoch", () => {
  const root = "ab".repeat(32);
  const trust = { chainId: 45261, epochBlocks: 50, laneARoot: root, laneBRoot: root };
  assert.equal(trustRefusal(JSON.stringify(trust)), null);
  assert.match(trustRefusal("nonsense"), /not JSON/);
  assert.match(trustRefusal("[]"), /object/);
  assert.match(trustRefusal(JSON.stringify({ ...trust, laneBRoot: "ab" })), /laneBRoot/);
  assert.match(trustRefusal(JSON.stringify({ ...trust, epochBlocks: 0 })), /epochBlocks/);
});
