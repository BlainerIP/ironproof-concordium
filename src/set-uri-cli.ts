// Pin the hosted Agent Card's hash on chain (CIS-8004.setAgentURI), after checking that the
// card is really served, byte for byte, at its URI. Refuses to pin a hash the web does not serve.
//
//   node src/set-uri-cli.ts --card <file> --uri <url> --token <id> --owner <account> [--key <wallet export>]

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { callTool } from "./mcp.ts";
import { readWalletKey } from "./key.ts";
import { TESTNET, sendContractUpdate, testnetClient } from "./chain.ts";

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: { card: { type: "string" }, uri: { type: "string" }, token: { type: "string" }, owner: { type: "string" }, key: { type: "string" } },
  });
  if (!values.card || !values.uri || !values.token || !values.owner || !/^[0-9]+$/.test(values.token)) {
    console.error("usage: set-uri-cli.ts --card <file> --uri <url> --token <id> --owner <account> [--key <wallet export>]");
    return 2;
  }
  const local = createHash("sha256").update(readFileSync(values.card)).digest("hex");
  let served: string;
  try {
    const res = await fetch(values.uri, { signal: AbortSignal.timeout(20000), cache: "no-store" });
    if (!res.ok) {
      console.error(`card not served: HTTP ${res.status} at ${values.uri}`);
      return 1;
    }
    served = createHash("sha256").update(Buffer.from(await res.arrayBuffer())).digest("hex");
  } catch (e) {
    console.error(`card not reachable at ${values.uri}: ${(e as Error).message}`);
    return 1;
  }
  console.log(`local      ${local}`);
  console.log(`served     ${served}`);
  if (served !== local) {
    console.error("served bytes differ from the card file: refusing to pin");
    return 1;
  }
  const payload = (await callTool("build_set_agent_uri", {
    token_id: values.token, agent_uri: values.uri, metadata_hash_hex: local, sender: values.owner, network: "testnet",
  })) as { contract_address?: { index?: number; subindex?: number }; receive_name?: unknown; parameter_hex?: unknown; suggested_energy?: unknown };
  const ca = payload.contract_address;
  if (ca?.index === undefined || ca.subindex === undefined || BigInt(ca.index) !== TESTNET.registry[0] || BigInt(ca.subindex) !== TESTNET.registry[1]) {
    console.error("payload does not target the expected registry");
    return 1;
  }
  if (typeof payload.receive_name !== "string" || !payload.receive_name.startsWith("CIS-8004.") ||
      typeof payload.parameter_hex !== "string" || typeof payload.suggested_energy !== "number") {
    console.error(`unexpected build_set_agent_uri result: ${JSON.stringify(payload).slice(0, 300)}`);
    return 1;
  }
  console.log(`contract   <${TESTNET.registry[0]},${TESTNET.registry[1]}> ${payload.receive_name}`);
  if (!values.key) {
    console.log("dry run    nothing sent (no --key)");
    return 0;
  }
  const sent = await sendContractUpdate(
    testnetClient(), readWalletKey(values.key, process.cwd()), TESTNET.registry,
    payload.receive_name, payload.parameter_hex, BigInt(payload.suggested_energy),
  );
  console.log(`pinned     ${TESTNET.explorerTx}${sent.txHash}`);
  return 0;
}

main().then(
  (rc) => process.exit(rc),
  (e: unknown) => {
    console.error(`ERROR ${(e as Error).message}`);
    process.exit(1);
  },
);
