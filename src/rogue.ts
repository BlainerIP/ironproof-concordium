// The attack: someone has stolen the payer's key and pays the seller directly, skipping Ironproof.
// Run against a seller started with --require-ironproof. Both attempts MUST be refused (HTTP 403).
//
//   1. pay with no decision at all;
//   2. replay a real PROCEED: copy the memo and dossier of a payment that was already served.
//
//   node src/rogue.ts --key <wallet export> --seller <url> --pay-to <account> --replay-dossier <file>
// Exit 0 only if both attacks were refused.

import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { sendTransfer, testnetClient, TESTNET } from "./chain.ts";
import { loadDossier, recordFor, verdictEntries } from "./dossier.ts";
import { encodeRecord } from "./record.ts";
import { NETWORK, X402_VERSION } from "./x402-provider.ts";

async function present(seller: string, txHash: string, dossier: unknown): Promise<number> {
  const payload = dossier === undefined ? { txHash } : { txHash, dossier };
  const header = Buffer.from(JSON.stringify({ x402Version: X402_VERSION, scheme: "exact", network: NETWORK, payload })).toString("base64");
  const res = await fetch(seller, { headers: { "x-payment": header }, signal: AbortSignal.timeout(180000) });
  const body = (await res.json()) as { error?: string };
  console.log(`   seller     HTTP ${res.status}  ${body.error ?? "served"}`);
  return res.status;
}

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: { key: { type: "string" }, seller: { type: "string" }, "pay-to": { type: "string" }, "replay-dossier": { type: "string" } },
  });
  if (!values.key || !values.seller || !values["pay-to"] || !values["replay-dossier"]) {
    console.error("usage: rogue.ts --key <wallet export> --seller <url> --pay-to <account> --replay-dossier <file>");
    return 2;
  }
  const wallet = readFileSync(values.key, "utf8");
  const client = testnetClient();
  const price = 5_000_000n;
  let refused = 0;

  console.log("\n▸ attack 1: stolen key, pay directly, no Ironproof decision");
  const a1 = await sendTransfer(client, wallet, values["pay-to"], price, null);
  console.log(`   paid       ${TESTNET.explorerTx}${a1.txHash}`);
  if ((await present(values.seller, a1.txHash, undefined)) === 403) refused++;

  console.log("\n▸ attack 2: stolen key, replay a real PROCEED already used");
  const dossier = loadDossier(values["replay-dossier"]);
  const entry = verdictEntries(dossier)[0];
  if (entry === undefined) throw new Error("replay dossier has no verdict");
  const token = BigInt(readFileSync("agent/token.txt", "utf8").trim());
  const a2 = await sendTransfer(client, wallet, values["pay-to"], price, encodeRecord(recordFor(entry, token, TESTNET.registry)));
  console.log(`   paid       ${TESTNET.explorerTx}${a2.txHash}  (copied memo)`);
  if ((await present(values.seller, a2.txHash, dossier)) === 403) refused++;

  console.log(`\n${refused}/2 attacks refused by the seller`);
  return refused === 2 ? 0 : 1;
}

main().then(
  (rc) => process.exit(rc),
  (e: unknown) => {
    console.error(`ERROR ${(e as Error).message}`);
    process.exit(1);
  },
);
