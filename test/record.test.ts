import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { decodeRecord, encodeRecord, RecordError, bytesToHex, type AnchorRecord } from "../src/record.ts";
import { loadDossier, recordFor, verdictEntries } from "../src/dossier.ts";
import { compareAnchor, overall } from "../src/verify.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
// Real sealed decisions produced by the Ironproof engine, kept in this repository so the tests
// run anywhere: one PROCEED (approved supplier) and one BLOCK (unapproved recipient, R3).
const WIRE = join(HERE, "..", "dossiers", "c26-pay-supplier.json");
const WIRE_BLOCKED = join(HERE, "..", "dossiers", "c26-pay-unknown.json");
const REG = [12802n, 0n] as const;
const OWNER = "446NiwZjaHUrAy23irACLDmwzZsUWQngUAvmeZ7i2fAQaMfzcY";

const base: AnchorRecord = {
  entryHashHex: "ab".repeat(64),
  policyHashHex: "cd".repeat(64),
  decision: "BLOCK",
  agentTokenId: 1019n,
  registry: REG,
};

test("round trip, and the record fits a register-data transaction", () => {
  const enc = encodeRecord(base);
  assert.ok(enc.length <= 256, `${enc.length} bytes`);
  assert.deepEqual(decodeRecord(enc), base);
});

test("maximum token id still fits and round-trips", () => {
  const r = { ...base, agentTokenId: (1n << 64n) - 1n };
  assert.deepEqual(decodeRecord(encodeRecord(r)), r);
});

test("rejects out-of-range and malformed inputs", () => {
  assert.throws(() => encodeRecord({ ...base, agentTokenId: 1n << 64n }), RecordError);
  assert.throws(() => encodeRecord({ ...base, agentTokenId: -1n }), RecordError);
  assert.throws(() => encodeRecord({ ...base, entryHashHex: "AB".repeat(64) }), RecordError);
  assert.throws(() => encodeRecord({ ...base, policyHashHex: "cd".repeat(63) }), RecordError);
  assert.throws(() => decodeRecord(new Uint8Array()), RecordError);
});

test("rejects trailing bytes, truncation, wrong kind, and non-canonical integers", () => {
  const enc = encodeRecord(base);
  assert.throws(() => decodeRecord(Uint8Array.from([...enc, 0])), /trailing/);
  assert.throws(() => decodeRecord(enc.slice(0, enc.length - 1)), RecordError);
  const hex = bytesToHex(enc);
  const kindHex = bytesToHex(new TextEncoder().encode("ironproof/decision"));
  const otherKind = bytesToHex(new TextEncoder().encode("ironproof/decisioX"));
  const wrongKind = Uint8Array.from(Buffer.from(hex.replace(kindHex, otherKind), "hex"));
  assert.throws(() => decodeRecord(wrongKind), /kind/);
  // decision code 0 written as a one-byte-length integer (0x18 0x00) instead of 0x00:
  const dKey = "6164"; // text(1) "d"
  const idx = hex.indexOf(dKey);
  assert.ok(idx >= 0);
  const longForm = hex.slice(0, idx + 4) + "1800" + hex.slice(idx + 6);
  assert.throws(() => decodeRecord(Uint8Array.from(Buffer.from(longForm, "hex"))), /non-canonical/);
});

test("real sealed receipts: PROCEED and BLOCK entries become records that compare VERIFIED", () => {
  for (const [file, want] of [[WIRE, "PROCEED"], [WIRE_BLOCKED, "BLOCK"]] as const) {
    const entries = verdictEntries(loadDossier(file));
    assert.equal(entries.length, 1, file);
    const e = entries[0];
    assert.ok(e);
    assert.equal(e.decision, want);
    const rec = decodeRecord(encodeRecord(recordFor(e, 1019n, REG)));
    const checks = compareAnchor(rec, entries, OWNER, REG, { ownerAccount: OWNER, status: "Active" });
    assert.equal(overall(checks), "VERIFIED", JSON.stringify(checks));
  }
});

test("each comparison bites: flipped decision, other policy, other dossier, wrong sender, revoked agent, other registry", () => {
  const entries = verdictEntries(loadDossier(WIRE));
  const e = entries[0];
  assert.ok(e);
  const good = recordFor(e, 1019n, REG);
  const agent = { ownerAccount: OWNER, status: "Active" };
  const failing = (r: AnchorRecord, sender = OWNER, a: typeof agent | null = agent, list = entries) =>
    compareAnchor(r, list, sender, REG, a).filter((c) => c.outcome === "FAIL").map((c) => c.name);

  assert.deepEqual(failing({ ...good, decision: "BLOCK" }), ["decision-matches"]);
  assert.deepEqual(failing({ ...good, policyHashHex: "00".repeat(64) }), ["policy-matches"]);
  assert.deepEqual(failing(good, OWNER, agent, verdictEntries(loadDossier(WIRE_BLOCKED)))[0], "entry-in-dossier");
  assert.deepEqual(failing(good, "3kBx2h5Y2veb4hZgAJWPrr8RyQESKm5TjzF3ti1QQ4VSYLwK1G"), ["sender-owns-agent"]);
  assert.deepEqual(failing(good, OWNER, { ownerAccount: OWNER, status: "Revoked" }), ["agent-active"]);
  assert.deepEqual(failing({ ...good, registry: [10082n, 0n] }), ["registry-expected"]);
});

test("unreachable registry is INCOMPLETE, never VERIFIED", () => {
  const entries = verdictEntries(loadDossier(WIRE));
  const e = entries[0];
  assert.ok(e);
  const checks = compareAnchor(recordFor(e, 1019n, REG), entries, OWNER, REG, null);
  assert.equal(overall(checks), "INCOMPLETE");
  assert.equal(overall([]), "INCOMPLETE");
});
