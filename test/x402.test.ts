import { test } from "node:test";
import assert from "node:assert/strict";
import { judgePayment, parsePaymentHeader, NETWORK, type PaymentRequirements } from "../src/x402-provider.ts";
import { encodeRecord } from "../src/record.ts";
import type { FinalizedTransfer } from "../src/chain.ts";

const PAY_TO = "3M6v4mdHoLE3AewnHn1q6TovZHcKFBdSCWa77B9JEMrtXz7CBJ";
const OTHER = "446NiwZjaHUrAy23irACLDmwzZsUWQngUAvmeZ7i2fAQaMfzcY";
const req: PaymentRequirements = {
  scheme: "exact", network: NETWORK, maxAmountRequired: "5000000", payTo: PAY_TO,
  resource: "http://127.0.0.1:8788/data", description: "x", asset: "CCD",
};
const tx = (over: Partial<FinalizedTransfer> = {}): FinalizedTransfer => ({
  txHash: "aa".repeat(32), blockHash: "bb".repeat(32), sender: OTHER, to: PAY_TO, microCcd: 5_000_000n, memo: null, ...over,
});

test("a correct payment is accepted", () => {
  assert.equal(judgePayment(tx(), req, new Set()).ok, true);
});

test("each payment check bites: wrong payee, underpaid, reused", () => {
  const wrong = judgePayment(tx({ to: OTHER }), req, new Set());
  assert.equal(wrong.ok, false);
  const under = judgePayment(tx({ microCcd: 4_999_999n }), req, new Set());
  assert.equal(under.ok, false);
  const reused = judgePayment(tx(), req, new Set(["aa".repeat(32)]));
  assert.equal(reused.ok, false);
});

test("an Ironproof record in the memo is reported; any other memo is accepted but not reported", () => {
  const rec = encodeRecord({ entryHashHex: "ab".repeat(64), policyHashHex: "cd".repeat(64), decision: "PROCEED", agentTokenId: 1022n, registry: [12802n, 0n] });
  const withRec = judgePayment(tx({ memo: rec }), req, new Set());
  assert.ok(withRec.ok && withRec.decision?.decision === "PROCEED" && withRec.decision.agentTokenId === 1022n);
  const junk = judgePayment(tx({ memo: Uint8Array.from([1, 2, 3]) }), req, new Set());
  assert.ok(junk.ok && junk.decision === null);
});

test("X-PAYMENT header: valid parses, anything else is refused", () => {
  const ok = Buffer.from(JSON.stringify({ x402Version: 1, scheme: "exact", network: NETWORK, payload: { txHash: "cc".repeat(32) } })).toString("base64");
  assert.equal(parsePaymentHeader(ok).payload.txHash, "cc".repeat(32));
  for (const bad of [
    "not-base64-json",
    Buffer.from(JSON.stringify({ x402Version: 2, scheme: "exact", network: NETWORK, payload: { txHash: "cc".repeat(32) } })).toString("base64"),
    Buffer.from(JSON.stringify({ x402Version: 1, scheme: "exact", network: "base-sepolia", payload: { txHash: "cc".repeat(32) } })).toString("base64"),
    Buffer.from(JSON.stringify({ x402Version: 1, scheme: "exact", network: NETWORK, payload: { txHash: "CC".repeat(32) } })).toString("base64"),
  ]) {
    assert.throws(() => parsePaymentHeader(bad));
  }
});
