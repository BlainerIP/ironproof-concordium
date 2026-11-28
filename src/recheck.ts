// Shared re-check steps, used by the re-checker CLI AND by the x402 seller, so both judge a
// decision with exactly the same code.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import type { AnchorRecord } from "./record.ts";
import { loadDossier, verdictEntries } from "./dossier.ts";
import { TESTNET } from "./chain.ts";
import { compareAnchor, type AgentInfo, type Check } from "./verify.ts";

const MCP_URL = "https://agent-registry-mcp.concordium.com/mcp";

// Concordium's hosted registry sometimes misses a call: on the night of 2026-11-28, 3 re-checks out of 62
// came back INCOMPLETE for that reason alone. A miss is retried; after the last attempt it stays
// NOT_CHECKED, never a pass.
export const REGISTRY_ATTEMPTS = 3;

export async function agentOf(
  tokenId: bigint,
  fetchFn: typeof fetch = fetch,
  pauseMs = 1500,
): Promise<AgentInfo | null> {
  for (let attempt = 1; attempt <= REGISTRY_ATTEMPTS; attempt++) {
    const info = await agentOfOnce(tokenId, fetchFn);
    if (info !== null) return info;
    if (attempt < REGISTRY_ATTEMPTS) await new Promise((r) => setTimeout(r, pauseMs));
  }
  return null;
}

async function agentOfOnce(tokenId: bigint, fetchFn: typeof fetch): Promise<AgentInfo | null> {
  try {
    const res = await fetchFn(MCP_URL, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "agent_of", arguments: { token_id: tokenId.toString(), network: "testnet" } },
      }),
      signal: AbortSignal.timeout(20000),
    });
    if (!res.ok) return null;
    const body = (await res.json()) as { result?: { isError?: boolean; content?: Array<{ text?: string }> } };
    const text = body.result?.content?.[0]?.text;
    if (body.result?.isError === true || typeof text !== "string") return null;
    const info = JSON.parse(text) as { owner_account?: unknown; status?: unknown };
    if (typeof info.owner_account !== "string" || typeof info.status !== "string") return null;
    return { ownerAccount: info.owner_account, status: info.status };
  } catch {
    // Unreachable registry is reported as NOT_CHECKED by compareAnchor, never as a pass.
    return null;
  }
}

// A verifier's own refusal always starts a line with one of these words. Node also exits 1 when a
// script crashes (missing module, uncaught error): before 2026-11-28 that crash was read as FAIL and
// the re-checker printed REFUTED. A crash says nothing about the dossier, so it is NOT_CHECKED.
const VERDICT_FAIL = /^\s*(?:seq=\S+\s+)?(FAILED|REFUTED)\b/m;

/** Maps a verifier's exit to a check. Only a recognised verdict is PASS or FAIL; anything else is NOT_CHECKED. */
export function classifyVerifierExit(name: string, status: number | null, stdout: string, stderr: string): Check {
  const firstLine = stdout.split("\n").find((l) => l.trim() !== "") ?? stderr.split("\n").find((l) => l.trim() !== "") ?? "";
  if (status === 0) return { name, outcome: "PASS", detail: firstLine };
  if (status === 1 && (VERDICT_FAIL.test(stdout) || VERDICT_FAIL.test(stderr))) {
    return { name, outcome: "FAIL", detail: firstLine };
  }
  if (status === 4) {
    return { name, outcome: "NOT_CHECKED", detail: `exit 4, signing key not authenticated: ${firstLine}` };
  }
  return { name, outcome: "NOT_CHECKED", detail: `exit ${String(status)}, no verdict from the verifier: ${firstLine}` };
}

export function runVerifier(name: string, script: string, args: readonly string[]): Check {
  if (!existsSync(script)) return { name, outcome: "NOT_CHECKED", detail: `verifier not found: ${script}` };
  const r = spawnSync(process.execPath, [script, ...args], { encoding: "utf8", timeout: 120000 });
  return classifyVerifierExit(name, r.status, r.stdout ?? "", r.stderr ?? "");
}

/**
 * Everything after "is it on chain": dossier match, owner, and the two independent verifiers.
 * The seal verifier gets the key log: without it, it can only say the chain is intact, not WHOSE key
 * signed it (exit 4). The log is checked against the Ironproof root pinned beside the verifier
 * (sceal/IRONPROOF_ROOT_FINGERPRINT), the value published in DNS at _sceal.ironproof.ai.
 */
export async function recheckAgainstDossier(
  record: AnchorRecord,
  dossierPath: string,
  sender: string,
  verifiersDir: string,
  keylogPath: string,
): Promise<Check[]> {
  const entries = verdictEntries(loadDossier(dossierPath));
  const agent = await agentOf(record.agentTokenId);
  const checks = compareAnchor(record, entries, sender, TESTNET.registry, agent);
  const dir = resolve(verifiersDir);
  const keylog = resolve(keylogPath);
  checks.push(existsSync(keylog)
    ? runVerifier("dossier-intact", join(dir, "sceal", "verifier-ts", "verify.ts"), [dossierPath, "--keylog", keylog])
    : { name: "dossier-intact", outcome: "NOT_CHECKED", detail: `key log not found: ${keylog}` });
  checks.push(runVerifier("verdict-rederived", join(dir, "verifier-ts", "verify-verdict.ts"), [dossierPath]));
  return checks;
}
