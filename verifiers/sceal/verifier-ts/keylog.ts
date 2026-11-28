/**
 * Key transparency log (SPEC_CANON.md §10), read by the independent verifier. Written from the specification,
 * sharing no code with sceal/keylog.py (2026-11-25, decision A2 of Dom: verify.ts said INTACT at best because it
 * read no key log).
 *
 * What it checks, entry by entry (§10.2, §10.3, §10.7): seq order; the prev_hash chain from GENESIS; key_id covers
 * both public halves; witnesses_hash; entry_hash recomputed from the preimage (role only when non-empty,
 * method/locator only for attest/withdraw, and a register/retire that carries them is rejected); the root's two
 * signatures on every entry; the subject's two signatures on every register (proof of possession).
 *
 * What it does NOT do: re-check RFC 3161 tokens or beacons (no CMS reader here). So it cannot tell whether a seal
 * predates a key's retirement: for a retired key, main() says INTACT and points to `sceal verify`.
 */

import type { Json } from "./verify.ts";
import { JsonReader, hashCanonical as hashOf, verifyDualSig } from "./verify.ts";

const GENESIS_PREV = "0".repeat(128);
const ACTIONS = new Set(["register", "retire", "attest", "withdraw"]);
const PLACE_ACTIONS = new Set(["attest", "withdraw"]);

function asMap(v: Json | undefined): Map<string, Json> | null {
  return v instanceof Map ? v : null;
}

function s(m: Map<string, Json>, k: string): string {
  const v = m.get(k);
  return typeof v === "string" ? v : "";
}

export function parseKeyLog(text: string): Map<string, Json> {
  const v = JsonReader.parse(text);
  const m = asMap(v);
  if (m === null) throw new Error("key log is not a JSON object");
  return m;
}

export function keyIdOf(edHex: string, pqHex: string, alg: string): string {
  return hashOf(new Map<string, Json>([["ed25519_pub_hex", edHex], ["mldsa_pub_hex", pqHex], ["mldsa_alg", alg]]));
}

export function rootFingerprint(log: Map<string, Json>): string {
  const r = asMap(log.get("root"));
  if (r === null) return "";
  return keyIdOf(s(r, "ed25519_pub_hex"), s(r, "mldsa_pub_hex"), s(r, "mldsa_alg"));
}

/** Every failure of the log itself; [] means the whole log verifies. */
export function verifyKeyLog(log: Map<string, Json>): string[] {
  const failures: string[] = [];
  const root = asMap(log.get("root"));
  if (root === null) return ["key log carries no root"];
  const rootEd = s(root, "ed25519_pub_hex");
  const rootPq = s(root, "mldsa_pub_hex");
  const entries = log.get("entries");
  if (!Array.isArray(entries)) return ["key log carries no entries array"];
  let prev = GENESIS_PREV;
  entries.forEach((raw, idx) => {
    const e = asMap(raw);
    const tag = `key log entry ${idx}`;
    if (e === null) { failures.push(`${tag}: not an object`); return; }
    const seq = e.get("seq");
    if (typeof seq !== "object" || seq === null || !("lexeme" in seq) || Number((seq as { lexeme: string }).lexeme) !== idx) {
      failures.push(`${tag}: out-of-order seq`);
    }
    const action = s(e, "action");
    if (!ACTIONS.has(action)) failures.push(`${tag}: unknown action ${JSON.stringify(action)}`);
    if (s(e, "prev_hash") !== prev) failures.push(`${tag}: broken link (prev_hash)`);
    const ed = s(e, "ed25519_pub_hex"), pq = s(e, "mldsa_pub_hex"), alg = s(e, "mldsa_alg");
    if (keyIdOf(ed, pq, alg) !== s(e, "key_id")) failures.push(`${tag}: key_id does not cover both halves`);
    const w = e.get("witnesses");
    if (hashOf(w === undefined || w === null ? [] : w) !== s(e, "witnesses_hash")) {
      failures.push(`${tag}: witnesses_hash mismatch`);
    }
    if (!PLACE_ACTIONS.has(action) && (s(e, "method") !== "" || s(e, "locator") !== "")) {
      failures.push(`${tag}: a ${action} entry carries an unsigned method/locator (§10.7)`);
    }
    const pre = new Map<string, Json>([
      ["seq", e.get("seq") as Json], ["action", action], ["key_id", s(e, "key_id")],
      ["ed25519_pub_hex", ed], ["mldsa_pub_hex", pq], ["mldsa_alg", alg],
      ["effective_at", s(e, "effective_at")], ["reason", s(e, "reason")], ["prev_hash", s(e, "prev_hash")],
      ["witnesses_hash", s(e, "witnesses_hash")],
    ]);
    if (s(e, "role") !== "") pre.set("role", s(e, "role"));
    if (PLACE_ACTIONS.has(action)) { pre.set("method", s(e, "method")); pre.set("locator", s(e, "locator")); }
    const h = hashOf(pre);
    if (h !== s(e, "entry_hash")) failures.push(`${tag}: entry_hash does not match its preimage`);
    const rootErr = verifyDualSig(h, s(e, "sig_root_ed25519"), s(e, "sig_root_mldsa65"), rootEd, rootPq);
    if (rootErr !== null) failures.push(`${tag}: root signature: ${rootErr}`);
    if (action === "register") {
      const subErr = verifyDualSig(h, s(e, "sig_subject_ed25519"), s(e, "sig_subject_mldsa65"), ed, pq);
      if (subErr !== null) failures.push(`${tag}: proof of possession: ${subErr}`);
    }
    prev = s(e, "entry_hash");
  });
  return failures;
}

export type KeyStatus = { state: "unknown" | "registered" | "retired"; registeredAt: string; retiredAt: string };

/** Registration and retirement of one key, from the log alone (no clock: see the header). */
export function keyStatus(log: Map<string, Json>, edHex: string, pqHex: string, alg: string): KeyStatus {
  const kid = keyIdOf(edHex, pqHex, alg);
  let registeredAt = "", retiredAt = "";
  const entries = log.get("entries");
  if (Array.isArray(entries)) {
    for (const raw of entries) {
      const e = asMap(raw);
      if (e === null || s(e, "key_id") !== kid) continue;
      if (s(e, "action") === "register" && registeredAt === "") registeredAt = s(e, "effective_at");
      if (s(e, "action") === "retire" && retiredAt === "") retiredAt = s(e, "effective_at");
    }
  }
  const state = registeredAt === "" ? "unknown" : retiredAt === "" ? "registered" : "retired";
  return { state, registeredAt, retiredAt };
}

/** Attestations still standing (an attest not withdrawn at the same method + locator). */
export function attestationCount(log: Map<string, Json>): number {
  const live = new Set<string>();
  const entries = log.get("entries");
  if (!Array.isArray(entries)) return 0;
  for (const raw of entries) {
    const e = asMap(raw);
    if (e === null) continue;
    const place = `${s(e, "method")}|${s(e, "locator")}`;
    if (s(e, "action") === "attest") live.add(place);
    if (s(e, "action") === "withdraw") live.delete(place);
  }
  return live.size;
}
