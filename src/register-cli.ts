// Register our agent in the Concordium Agent Registry (CIS-8004, testnet).
//
//   node src/register-cli.ts --card agent/ironproof-gate-demo.json --uri <public url> --owner <account> [--key <wallet export>]
//
// The card hash is computed here from the exact file bytes (SHA-256), the same bytes that must be
// served at --uri. Without --key: dry run, prints the payload Concordium's server built, sends nothing.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { callTool } from "./mcp.ts";
import { readWalletKey } from "./key.ts";
import { TESTNET, sendContractUpdate, testnetClient } from "./chain.ts";

interface RegisterPayload {
  contract_address: { index: number; subindex: number };
  receive_name: string;
  parameter_hex: string;
  suggested_energy: number;
}

function isRegisterPayload(v: unknown): v is RegisterPayload {
  if (typeof v !== "object" || v === null) return false;
  const o = v as Record<string, unknown>;
  const ca = o["contract_address"] as Record<string, unknown> | undefined;
  return (
    typeof ca === "object" && ca !== null && typeof ca["index"] === "number" && typeof ca["subindex"] === "number" &&
    typeof o["receive_name"] === "string" && typeof o["parameter_hex"] === "string" &&
    typeof o["suggested_energy"] === "number"
  );
}

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: { card: { type: "string" }, uri: { type: "string" }, owner: { type: "string" }, key: { type: "string" } },
  });
  if (!values.card || !values.uri || !values.owner) {
    console.error("usage: register-cli.ts --card <file> --uri <url> --owner <account> [--key <wallet export>]");
    return 2;
  }
  const bytes = readFileSync(values.card);
  const hash = createHash("sha256").update(bytes).digest("hex");
  const payload = await callTool("build_register", {
    agent_uri: values.uri,
    metadata_hash_hex: hash,
    sender: values.owner,
    network: "testnet",
  });
  if (!isRegisterPayload(payload)) {
    console.error(`unexpected build_register result: ${JSON.stringify(payload).slice(0, 300)}`);
    return 1;
  }
  // Refuse a payload aimed anywhere but the registry we expect: the server is not trusted blindly.
  const want = TESTNET.registry;
  if (BigInt(payload.contract_address.index) !== want[0] || BigInt(payload.contract_address.subindex) !== want[1]) {
    console.error(`payload targets <${payload.contract_address.index},${payload.contract_address.subindex}>, expected <${want[0]},${want[1]}>`);
    return 1;
  }
  if (payload.receive_name !== "CIS-8004.register") {
    console.error(`payload calls ${payload.receive_name}, expected CIS-8004.register`);
    return 1;
  }
  console.log(`card       ${values.card}  sha256 ${hash}`);
  console.log(`uri        ${values.uri}`);
  console.log(`contract   <${want[0]},${want[1]}> ${payload.receive_name}  energy ${payload.suggested_energy}`);
  console.log(`parameter  ${payload.parameter_hex.length / 2} bytes`);
  if (!values.key) {
    console.log("dry run    nothing sent (no --key)");
    return 0;
  }
  const wallet = readWalletKey(values.key, process.cwd());
  const sent = await sendContractUpdate(
    testnetClient(), wallet, want, payload.receive_name, payload.parameter_hex, BigInt(payload.suggested_energy),
  );
  console.log(`registered tx ${sent.txHash} in block ${sent.blockHash}`);
  console.log(`explorer   ${TESTNET.explorerTx}${sent.txHash}`);
  // The registry indexer can lag finalization: ask a few times before giving up.
  for (let attempt = 0; attempt < 12; attempt++) {
    const mine = (await callTool("agents_by_owner", { owner_account: values.owner, network: "testnet" })) as {
      agents?: Array<{ token_id?: unknown; agent_uri?: unknown; metadata_hash_hex?: unknown }>;
    };
    const ids = (mine.agents ?? [])
      .filter((a) => a.agent_uri === values.uri && a.metadata_hash_hex === hash && typeof a.token_id === "number")
      .map((a) => a.token_id as number);
    if (ids.length > 0) {
      const id = Math.max(...ids);
      writeFileSync("agent/token.txt", `${id}\n`);
      console.log(`TOKEN ${id}`);
      return 0;
    }
    await new Promise((r) => setTimeout(r, 5000));
  }
  console.error("registered on chain, but the registry index did not show the agent within 60 s");
  return 3;
  return 0;
}

main().then(
  (rc) => process.exit(rc),
  (e: unknown) => {
    console.error(`ERROR ${(e as Error).message}`);
    process.exit(1);
  },
);
