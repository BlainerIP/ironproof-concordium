// Re-check an anchored Ironproof decision without trusting Ironproof.
//
//   node src/relecteur.ts --tx <hash> --dossier <sealed.json> --verifiers <dir>
//   node src/relecteur.ts --record-hex <hex> --sender <account> --dossier <sealed.json> --verifiers <dir>   (offline)
//   --keylog <file>   Ironproof's key log (default <verifiers>/keylog.json), checked against the pinned root
//
// It answers four questions, each from a source Ironproof does not control:
//   1. Is this transaction on Concordium, finalized, and an Ironproof decision record?   (the chain)
//   2. Does it point to one entry of the dossier, with the same decision and policy?     (comparison)
//   3. Is the dossier intact, signed by a key under the published root, verdict re-derived? (two independent verifiers)
//   4. Did the agent's registered owner send it, and is the agent active?               (Concordium agent registry)
// Exit: 0 VERIFIED, 1 REFUTED, 3 INCOMPLETE (something could not be checked), 2 usage.

import { join } from "node:path";
import { parseArgs } from "node:util";
import { decodeRecord } from "./record.ts";
import { ChainError, readRegisteredData, readTransfer, testnetClient, type RegisteredData } from "./chain.ts";
import { overall, type Check } from "./verify.ts";
import { recheckAgainstDossier } from "./recheck.ts";

function hexToBytes(hex: string): Uint8Array {
  if (!/^([0-9a-f]{2})+$/.test(hex)) throw new Error("--record-hex must be lowercase hex");
  return Uint8Array.from(hex.match(/../g) ?? [], (h) => parseInt(h, 16));
}

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      tx: { type: "string" },
      "record-hex": { type: "string" },
      sender: { type: "string" },
      dossier: { type: "string" },
      verifiers: { type: "string" },
      keylog: { type: "string" },
    },
  });
  if (!values.dossier || !values.verifiers || (!values.tx && !(values["record-hex"] && values.sender))) {
    console.error("usage: relecteur.ts (--tx <hash> | --record-hex <hex> --sender <account>) --dossier <file> --verifiers <dir> [--keylog <file>]");
    return 2;
  }
  // Default: the published copy of Ironproof's key log, exported next to the verifiers.
  const keylog = values.keylog ?? join(values.verifiers, "keylog.json");
  const checks: Check[] = [];
  let data: Uint8Array;
  let sender: string;
  if (values.tx) {
    const client = testnetClient();
    let reg: RegisteredData;
    try {
      reg = await readRegisteredData(client, values.tx);
    } catch (e) {
      // An x402 payment carries its decision record in the transfer memo.
      if (!(e instanceof ChainError) || !e.message.startsWith("not a register-data transaction")) throw e;
      const t = await readTransfer(client, values.tx);
      if (t.memo === null) throw new ChainError("transfer without memo: no decision record to re-check");
      reg = { txHash: t.txHash, blockHash: t.blockHash, sender: t.sender, data: t.memo };
    }
    checks.push({ name: "on-chain", outcome: "PASS", detail: `finalized in block ${reg.blockHash}` });
    data = reg.data;
    sender = reg.sender;
  } else {
    checks.push({ name: "on-chain", outcome: "NOT_CHECKED", detail: "offline mode: record given by hand" });
    data = hexToBytes(values["record-hex"] ?? "");
    sender = values.sender ?? "";
  }
  const record = decodeRecord(data);
  checks.push(...(await recheckAgainstDossier(record, values.dossier, sender, values.verifiers, keylog)));

  for (const c of checks) console.log(`${c.outcome.padEnd(11)} ${c.name.padEnd(18)} ${c.detail}`);
  const verdict = overall(checks);
  console.log(`\n${verdict}`);
  return verdict === "VERIFIED" ? 0 : verdict === "REFUTED" ? 1 : 3;
}

main().then(
  (rc) => process.exit(rc),
  (e: unknown) => {
    console.error(`ERROR ${(e as Error).message}`);
    process.exit(1);
  },
);
