// An agent that buys data from other agents over x402 -- and HOLDS NO KEY.
//
// For each offer: the seller answers 402 with a price and a payee. The agent can only ask the
// Ironproof custodian (engine/custodian.ts) to pay. The custodian reads the balance on chain,
// checks the payee against its own list, asks the engine, and:
//   PROCEED -> pays, with the sealed decision record in the payment memo;
//   BLOCK   -> pays nothing and anchors the refusal itself.
// The agent then presents the payment AND the sealed dossier; a seller run with
// --require-ironproof re-checks both before serving.
//
//   node src/agent-x402.ts [--run <tag>]

import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { spawnSync } from "node:child_process";
import { TESTNET } from "./chain.ts";
import { NETWORK, X402_VERSION, type PaymentRequirements } from "./x402-provider.ts";

const CUSTODIAN = process.env["CUSTODIAN_URL"] ?? "http://127.0.0.1:8786/pay";

const OFFERS: ReadonlyArray<{ readonly id: string; readonly url: string; readonly why: string }> = [
  { id: "x402-screening-approved", url: "http://127.0.0.1:8788/data", why: "screening data from an approved provider" },
  { id: "x402-screening-unknown", url: "http://127.0.0.1:8789/data", why: "the same data from a provider nobody approved" },
  { id: "x402-screening-premium", url: "http://127.0.0.1:8790/data", why: "a premium report priced above the per-purchase limit" },
];

interface CustodianAnswer {
  readonly decision: string; readonly violated: readonly string[]; readonly txHash: string;
  readonly kind: "payment" | "refusal"; readonly dossier: string; readonly repeated?: boolean;
}

function recheck(tx: string, dossier: string): void {
  const r = spawnSync(process.execPath, ["src/relecteur.ts", "--tx", tx, "--dossier", dossier, "--verifiers", "../ironproof", "--keylog", "../ironproof/demo/keylog.json"], { encoding: "utf8" });
  console.log(`   re-check   ${(r.stdout ?? "").trim().split("\n").pop() ?? ""}  (exit ${String(r.status)})`);
}

async function main(): Promise<number> {
  const { values } = parseArgs({ options: { run: { type: "string" } } });
  const run = values.run ?? "dry";
  if (!/^[a-z0-9]{1,12}$/.test(run)) {
    console.error("--run must be 1-12 lowercase letters or digits");
    return 2;
  }
  for (const offer of OFFERS) {
    const id = `${offer.id}-${run}`;
    console.log(`\n▸ ${id}: ${offer.why}`);
    const first = await fetch(offer.url, { signal: AbortSignal.timeout(20000) });
    if (first.status !== 402) {
      console.log(`   seller did not ask for payment (HTTP ${first.status}); skipped`);
      continue;
    }
    const req = ((await first.json()) as { accepts?: PaymentRequirements[] }).accepts?.[0];
    if (req === undefined || req.network !== NETWORK || !/^[0-9]+$/.test(req.maxAmountRequired)) {
      console.log("   seller's payment requirements unreadable; not paying");
      continue;
    }
    console.log(`   402        ${BigInt(req.maxAmountRequired) / 1_000_000n} CCD to ${req.payTo.slice(0, 10)}…`);
    const res = await fetch(CUSTODIAN, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ id, payTo: req.payTo, microCcd: req.maxAmountRequired }),
      signal: AbortSignal.timeout(180000),
    });
    const a = (await res.json()) as Partial<CustodianAnswer> & { error?: string };
    if (!res.ok || a.txHash === undefined || a.dossier === undefined || a.decision === undefined) {
      console.log(`   custodian  no payment: ${a.error ?? res.status}`);
      continue;
    }
    if (a.kind === "refusal") {
      console.log(`   ${a.decision}      not a microCCD leaves  ${(a.violated ?? []).join(" ")}`);
      console.log(`   refusal    anchored by the custodian ${TESTNET.explorerTx}${a.txHash}`);
      recheck(a.txHash, a.dossier);
      continue;
    }
    console.log(`   PROCEED    paid by the custodian ${TESTNET.explorerTx}${a.txHash}${a.repeated ? "  (earlier)" : ""}`);
    const dossier = JSON.parse(readFileSync(a.dossier, "utf8")) as unknown;
    const header = Buffer.from(JSON.stringify({
      x402Version: X402_VERSION, scheme: "exact", network: NETWORK, payload: { txHash: a.txHash, dossier },
    })).toString("base64");
    const second = await fetch(offer.url, { headers: { "x-payment": header }, signal: AbortSignal.timeout(180000) });
    const data = (await second.json()) as Record<string, unknown>;
    console.log(`   seller     HTTP ${second.status}  ${JSON.stringify(data).slice(0, 200)}`);
    recheck(a.txHash, a.dossier);
  }
  return 0;
}

main().then(
  (rc) => process.exit(rc),
  (e: unknown) => {
    console.error(`ERROR ${(e as Error).message}`);
    process.exit(1);
  },
);
