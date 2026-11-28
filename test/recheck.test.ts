import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { agentOf, classifyVerifierExit, REGISTRY_ATTEMPTS, runVerifier } from "../src/recheck.ts";

// How a verifier's exit becomes a check. Before 2026-11-28 a crashed verifier (exit 1, no verdict)
// was read as FAIL and the re-checker printed REFUTED; and the seal verifier was run without the key
// log, so it could not say whose key signed the dossier.

test("exit 0 is a pass", () => {
  const c = classifyVerifierExit("dossier-intact", 0, "VERIFIED  2 entries\n", "");
  assert.equal(c.outcome, "PASS");
  assert.equal(c.detail, "VERIFIED  2 entries");
});

test("exit 1 with the seal verifier's own refusal is a fail", () => {
  const c = classifyVerifierExit("dossier-intact", 1, "", "FAILED  NOT AUTHORIZED — the signing key is not in this key log\n");
  assert.equal(c.outcome, "FAIL");
});

test("exit 1 with the verdict verifier's own refusal is a fail", () => {
  const out = "  seq=1  REFUTED  sealed verdict disagrees\nREFUTED  1 verdict(s) re-derived from their own sealed inputs\n";
  assert.equal(classifyVerifierExit("verdict-rederived", 1, out, "").outcome, "FAIL");
});

test("exit 4 (key not authenticated) is never a pass", () => {
  const c = classifyVerifierExit("dossier-intact", 4, "INTACT    2 entries\n", "");
  assert.equal(c.outcome, "NOT_CHECKED");
  assert.match(c.detail, /not authenticated/);
});

test("exit 1 without a verdict word is NOT_CHECKED, not FAIL", () => {
  const c = classifyVerifierExit("dossier-intact", 1, "", "node:internal/modules/esm/resolve:272\n  throw new ERR_MODULE_NOT_FOUND(\n");
  assert.equal(c.outcome, "NOT_CHECKED");
});

test("a killed or timed-out verifier is NOT_CHECKED", () => {
  assert.equal(classifyVerifierExit("dossier-intact", null, "", "").outcome, "NOT_CHECKED");
});

test("a real Node crash (missing module) is NOT_CHECKED end to end", () => {
  const dir = mkdtempSync(join(tmpdir(), "recheck-crash-"));
  const script = join(dir, "verify.ts");
  writeFileSync(script, 'import { x } from "./keylog.ts";\nconsole.log(x);\n');
  const c = runVerifier("dossier-intact", script, ["dossier.json"]);
  assert.equal(c.outcome, "NOT_CHECKED");
  assert.match(c.detail, /exit 1, no verdict/);
});

test("a missing verifier is NOT_CHECKED", () => {
  assert.equal(runVerifier("dossier-intact", join(tmpdir(), "no-such-verifier.ts"), []).outcome, "NOT_CHECKED");
});

// The hosted Agent Registry sometimes misses a call (3 re-checks out of 62 on 2026-11-28).
const GOOD = JSON.stringify({
  result: { content: [{ text: JSON.stringify({ owner_account: "3M6v4mdHoLE3AewnHn1q6TovZHcKFBdSCWa77B9JEMrtXz7CBJ", status: "Active" }) }] },
});

function fakeFetch(answers: Array<"throw" | "500" | "good">): { fn: typeof fetch; calls: () => number } {
  let n = 0;
  const fn = (async () => {
    const a = answers[Math.min(n, answers.length - 1)];
    n++;
    if (a === "throw") throw new Error("socket hang up");
    if (a === "500") return new Response("busy", { status: 500 });
    return new Response(GOOD, { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { fn, calls: () => n };
}

test("a registry miss is retried, and a later answer is used", async () => {
  const f = fakeFetch(["throw", "500", "good"]);
  const info = await agentOf(1022n, f.fn, 0);
  assert.equal(info?.status, "Active");
  assert.equal(f.calls(), 3);
});

test("a registry that never answers stays unreachable after the last attempt (NOT_CHECKED, never a pass)", async () => {
  const f = fakeFetch(["throw"]);
  assert.equal(await agentOf(1022n, f.fn, 0), null);
  assert.equal(f.calls(), REGISTRY_ATTEMPTS);
});

test("a registry that answers at once is asked once", async () => {
  const f = fakeFetch(["good"]);
  assert.equal((await agentOf(1022n, f.fn, 0))?.ownerAccount.slice(0, 4), "3M6v");
  assert.equal(f.calls(), 1);
});
