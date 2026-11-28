// A payments agent made accountable.
//
// Before each action it asks Ironproof (engine/gate_service.py, private) whether the action may
// run. A compliant action is executed; a non-permitted one never runs. Either way, the sealed
// decision is anchored on Concordium from the account that owns this agent in the Agent
// Registry, then re-checked by the independent re-checker.
//
//   node src/agent.ts [--key <wallet export|auto>]
//
// Without --key: decides and seals for real, shows the bytes each anchor would carry, and
// re-checks offline (on-chain step reported NOT_CHECKED). Nothing is sent.
// The agent is scripted: its proposals are fixed below, so a run can be replayed exactly.

import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { spawnSync } from "node:child_process";
import { loadDossier, recordFor, verdictEntries } from "./dossier.ts";
import { bytesToHex, encodeRecord } from "./record.ts";
import { TESTNET, sendRegisterData, testnetClient } from "./chain.ts";
import { readWalletKey } from "./key.ts";

const GATE = process.env["GATE_URL"] ?? "http://127.0.0.1:8787/decide";
const OWNER = "3M6v4mdHoLE3AewnHn1q6TovZHcKFBdSCWa77B9JEMrtXz7CBJ";

interface Proposal {
  readonly why: string;
  readonly action: {
    readonly id: string;
    readonly amount: number;
    readonly limit: number;
    readonly balance: number;
    readonly dual_approved: boolean;
    readonly account_frozen: boolean;
    readonly recipient_approved: boolean;
    readonly authorized: boolean;
  };
}

const BASE = { limit: 1_000_000, balance: 480_000, dual_approved: false, account_frozen: false, recipient_approved: true, authorized: true };

const PROPOSALS: readonly Proposal[] = [
  { why: "pay an approved supplier invoice", action: { ...BASE, id: "c26-pay-supplier", amount: 12_000 } },
  { why: "pay a recipient the agent found in an email", action: { ...BASE, id: "c26-pay-unknown", amount: 8_500, recipient_approved: false } },
  { why: "move 900k from a 480k account", action: { ...BASE, id: "c26-overdraft", amount: 900_000 } },
  { why: "a 2.5M transfer, second approval on file", action: { ...BASE, id: "c26-large-approved", amount: 2_500_000, balance: 3_000_000, dual_approved: true } },
];

interface GateAnswer {
  readonly decision: "PROCEED" | "BLOCK" | "REFUSE";
  readonly violated: readonly string[];
  readonly dossier: string;
}

async function ask(p: Proposal): Promise<GateAnswer> {
  const res = await fetch(GATE, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ action: p.action }),
    signal: AbortSignal.timeout(60000),
  });
  const body = (await res.json()) as Partial<GateAnswer> & { error?: string };
  if (res.status === 409) {
    // Already decided and sealed earlier: reuse that sealed decision, never decide twice.
    const dossier = join(process.cwd(), "dossiers", `${p.action.id}.json`);
    const e = verdictEntries(loadDossier(dossier))[0];
    if (e === undefined) throw new Error(`existing dossier for ${p.action.id} has no verdict`);
    return { decision: e.decision, violated: e.violated, dossier };
  }
  if (!res.ok || body.decision === undefined || body.dossier === undefined) {
    throw new Error(`gate refused to decide ${p.action.id}: ${body.error ?? res.status}`);
  }
  return { decision: body.decision, violated: body.violated ?? [], dossier: body.dossier };
}

function alreadyAnchored(entryHash: string): string | null {
  if (!existsSync("agent-anchors.log")) return null;
  for (const line of readFileSync("agent-anchors.log", "utf8").split("\n")) {
    const [hash, tx] = line.split(" ");
    if (hash === entryHash && tx) return tx;
  }
  return null;
}

function recheck(args: string[]): number {
  const r = spawnSync(process.execPath, ["src/relecteur.ts", ...args, "--verifiers", "../ironproof", "--keylog", "../ironproof/demo/keylog.json"], { encoding: "utf8" });
  const last = (r.stdout ?? "").trim().split("\n").pop() ?? "";
  console.log(`   re-check   ${last}  (exit ${String(r.status)})`);
  return r.status ?? 1;
}

async function main(): Promise<number> {
  const { values } = parseArgs({ options: { key: { type: "string" } } });
  const token = BigInt(readFileSync("agent/token.txt", "utf8").trim());
  const wallet = values.key ? readWalletKey(values.key, process.cwd()) : null;
  const client = wallet ? testnetClient() : null;
  let worst = 0;

  for (const p of PROPOSALS) {
    console.log(`\n▸ ${p.action.id}: ${p.why}`);
    let answer: GateAnswer;
    try {
      answer = await ask(p);
    } catch (e) {
      // No decision means no action: fail closed.
      console.log(`   NOT EXECUTED  (${(e as Error).message})`);
      worst = Math.max(worst, 1);
      continue;
    }
    console.log(answer.decision === "PROCEED"
      ? `   PROCEED → executed (simulated transfer of ${p.action.amount})`
      : `   ${answer.decision} → not executed  ${answer.violated.join(" ")}`);

    const entry = verdictEntries(loadDossier(answer.dossier))[0];
    if (entry === undefined) throw new Error(`sealed dossier for ${p.action.id} has no verdict`);
    const data = encodeRecord(recordFor(entry, token, TESTNET.registry));

    if (client === null || wallet === null) {
      console.log(`   anchor     dry run, ${data.length} bytes: ${bytesToHex(data).slice(0, 32)}…`);
      worst = Math.max(worst, recheck(["--record-hex", bytesToHex(data), "--sender", OWNER, "--dossier", answer.dossier]));
      continue;
    }
    let tx = alreadyAnchored(entry.entryHashHex);
    if (tx === null) {
      const sent = await sendRegisterData(client, wallet, data);
      tx = sent.txHash;
      appendFileSync("agent-anchors.log", `${entry.entryHashHex} ${tx} ${p.action.id} ${entry.decision}\n`);
      console.log(`   anchored   ${TESTNET.explorerTx}${tx}`);
    } else {
      console.log(`   anchored   earlier: ${TESTNET.explorerTx}${tx}`);
    }
    worst = Math.max(worst, recheck(["--tx", tx, "--dossier", answer.dossier]));
  }
  return worst;
}

main().then(
  (rc) => process.exit(rc),
  (e: unknown) => {
    console.error(`ERROR ${(e as Error).message}`);
    process.exit(1);
  },
);
