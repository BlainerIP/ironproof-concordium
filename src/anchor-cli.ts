// Anchor one sealed decision on Concordium testnet.
//
//   node src/anchor-cli.ts --dossier <sealed.json> --seq <n> --agent <token_id> [--key <wallet-export.json>]
//
// Without --key it is a dry run: prints the exact bytes that would go on chain and sends nothing.

import { readWalletKey } from "./key.ts";
import { parseArgs } from "node:util";
import { loadDossier, recordFor, verdictEntries } from "./dossier.ts";
import { bytesToHex, encodeRecord } from "./record.ts";
import { TESTNET, sendRegisterData, testnetClient } from "./chain.ts";

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      dossier: { type: "string" },
      seq: { type: "string" },
      agent: { type: "string" },
      key: { type: "string" },
    },
  });
  if (!values.dossier || !values.seq || !values.agent) {
    console.error("usage: anchor-cli.ts --dossier <file> --seq <n> --agent <token_id> [--key <wallet-export.json>]");
    return 2;
  }
  if (!/^[0-9]+$/.test(values.seq) || !/^[0-9]+$/.test(values.agent)) {
    console.error("--seq and --agent must be non-negative integers");
    return 2;
  }
  const seq = Number(values.seq);
  const entry = verdictEntries(loadDossier(values.dossier)).find((e) => e.seq === seq);
  if (entry === undefined) {
    console.error(`no verdict entry with seq ${seq} in ${values.dossier}`);
    return 2;
  }
  const data = encodeRecord(recordFor(entry, BigInt(values.agent), TESTNET.registry));
  console.log(`decision   ${entry.decision}  (action ${entry.actionId}, entry seq ${entry.seq})`);
  console.log(`record     ${data.length} bytes (limit 256)`);
  console.log(`hex        ${bytesToHex(data)}`);
  if (!values.key) {
    console.log("dry run    nothing sent (no --key)");
    return 0;
  }
  let walletJson: string;
  try {
    walletJson = readWalletKey(values.key, process.cwd());
  } catch (e) {
    console.error(`cannot read key: ${(e as Error).message}`);
    return 2;
  }
  const client = testnetClient();
  const sent = await sendRegisterData(client, walletJson, data);
  console.log(`anchored   tx ${sent.txHash} in block ${sent.blockHash}`);
  console.log(`explorer   ${TESTNET.explorerTx}${sent.txHash}`);
  return 0;
}

main().then(
  (rc) => process.exit(rc),
  (e: unknown) => {
    console.error(`ERROR ${(e as Error).message}`);
    process.exit(1);
  },
);
