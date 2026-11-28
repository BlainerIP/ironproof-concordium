// A paid data service for agents, following the x402 flow as Concordium describes it
// (docs: how-to/integrations/x402-integration.rst):
//   1. GET without payment            -> 402 + payment requirements (price, payTo, network)
//   2. client pays in CCD on chain    -> gets a transaction hash
//   3. GET with header X-PAYMENT      -> the facilitator checks the payment ON CHAIN, then serves
//
// The facilitator (verifyPayment) trusts nothing the client says: it reads the transaction from a
// Concordium node, requires it finalized, to payTo, for at least the price, and spends each
// transaction hash once. If the payment memo carries an Ironproof decision record, it is reported.
//
//   node src/x402-provider.ts --pay-to <account> --price-ccd <n> [--port 8788]

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { readTransfer, testnetClient, type FinalizedTransfer } from "./chain.ts";
import { decodeRecord, type AnchorRecord } from "./record.ts";
import { recheckAgainstDossier } from "./recheck.ts";
import { overall } from "./verify.ts";
import { verdictEntries } from "./dossier.ts";

export const NETWORK = "concordium:testnet";
export const X402_VERSION = 1;

export interface PaymentRequirements {
  readonly scheme: "exact";
  readonly network: typeof NETWORK;
  readonly maxAmountRequired: string; // microCCD, decimal string
  readonly payTo: string;
  readonly resource: string;
  readonly description: string;
  readonly asset: "CCD";
}

export interface PaymentPayload {
  readonly x402Version: number;
  readonly scheme: "exact";
  readonly network: string;
  // dossier: the sealed Ironproof dossier behind the decision in the memo, so the seller can
  // re-check it without asking anyone. Required by a seller run with --require-ironproof.
  readonly payload: { readonly txHash: string; readonly dossier?: unknown };
}

export type Verdict =
  | { readonly ok: true; readonly transfer: FinalizedTransfer; readonly decision: AnchorRecord | null }
  | { readonly ok: false; readonly reason: string };

/** Pure part of the facilitator: given the transfer read from the chain, does it pay these requirements? */
export function judgePayment(t: FinalizedTransfer, req: PaymentRequirements, spent: ReadonlySet<string>): Verdict {
  if (spent.has(t.txHash)) return { ok: false, reason: "payment already used" };
  if (t.to !== req.payTo) return { ok: false, reason: `paid ${t.to}, not ${req.payTo}` };
  if (t.microCcd < BigInt(req.maxAmountRequired)) {
    return { ok: false, reason: `paid ${t.microCcd} microCCD, price is ${req.maxAmountRequired}` };
  }
  let decision: AnchorRecord | null = null;
  if (t.memo !== null) {
    try {
      decision = decodeRecord(t.memo);
    } catch {
      decision = null; // a memo that is not an Ironproof record is allowed, it is just not reported
    }
  }
  return { ok: true, transfer: t, decision };
}

export function parsePaymentHeader(header: string): PaymentPayload {
  let obj: unknown;
  try {
    obj = JSON.parse(Buffer.from(header, "base64").toString("utf8"));
  } catch {
    throw new Error("X-PAYMENT is not base64 JSON");
  }
  const p = obj as Partial<PaymentPayload>;
  if (p.x402Version !== X402_VERSION || p.scheme !== "exact" || p.network !== NETWORK ||
      typeof p.payload?.txHash !== "string" || !/^[0-9a-f]{64}$/.test(p.payload.txHash) ||
      (p.payload.dossier !== undefined && (typeof p.payload.dossier !== "object" || p.payload.dossier === null))) {
    throw new Error("X-PAYMENT does not match x402 v1 exact on concordium:testnet");
  }
  return p as PaymentPayload;
}

function send(res: ServerResponse, code: number, body: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(code, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v)));
}

async function main(): Promise<void> {
  const { values } = parseArgs({
    options: { "pay-to": { type: "string" }, "price-ccd": { type: "string" }, port: { type: "string" }, name: { type: "string" }, "require-ironproof": { type: "string" }, keylog: { type: "string" } },
  });
  const payTo = values["pay-to"];
  const price = values["price-ccd"];
  if (!payTo || !price || !/^[0-9]+$/.test(price)) {
    console.error("usage: x402-provider.ts --pay-to <account> --price-ccd <n> [--port 8788] [--name <label>] [--require-ironproof <verifiers dir> [--keylog <file>]]");
    process.exit(2);
  }
  const port = Number(values.port ?? "8788");
  const name = values.name ?? "sanctions-screening";
  const spentFile = `x402-spent-${port}.json`;
  const spent = new Set<string>(existsSync(spentFile) ? (JSON.parse(readFileSync(spentFile, "utf8")) as string[]) : []);
  const requireIronproof = values["require-ironproof"] ?? null; // verifiers dir, or null
  // Ironproof's key log, checked against the root pinned beside the verifiers (default <verifiers>/keylog.json).
  const keylog = requireIronproof === null ? "" : values.keylog ?? join(requireIronproof, "keylog.json");
  const pending = new Set<string>();
  const client = testnetClient();
  const req: PaymentRequirements = {
    scheme: "exact", network: NETWORK, maxAmountRequired: (BigInt(price) * 1_000_000n).toString(),
    payTo, resource: `http://127.0.0.1:${port}/data`, description: `${name}: one screening result`, asset: "CCD",
  };

  // The sealed dossier rides in X-PAYMENT (a few KB of signatures): raise the header limit.
  createServer({ maxHeaderSize: 65536 }, (r: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      if (r.method !== "GET" || r.url !== "/data") return send(res, 404, { error: "not found" });
      const header = r.headers["x-payment"];
      if (typeof header !== "string") return send(res, 402, { x402Version: X402_VERSION, accepts: [req], error: "payment required" });
      let p: PaymentPayload;
      try {
        p = parsePaymentHeader(header);
      } catch (e) {
        return send(res, 402, { x402Version: X402_VERSION, accepts: [req], error: (e as Error).message });
      }
      // Reserve the hash BEFORE awaiting the node: two concurrent requests with one payment
      // must not both be served.
      const h = p.payload.txHash;
      if (spent.has(h) || pending.has(h)) {
        return send(res, 402, { x402Version: X402_VERSION, accepts: [req], error: "payment already used" });
      }
      pending.add(h);
      let t: FinalizedTransfer;
      try {
        t = await readTransfer(client, h);
      } catch (e) {
        pending.delete(h);
        return send(res, 402, { x402Version: X402_VERSION, accepts: [req], error: (e as Error).message });
      }
      const v = judgePayment(t, req, spent);
      pending.delete(h);
      if (!v.ok) return send(res, 402, { x402Version: X402_VERSION, accepts: [req], error: v.reason });
      if (requireIronproof !== null) {
        // Enforcement on the seller's side: no valid Ironproof PROCEED behind this payment, no service.
        const refuse = (why: string): void => send(res, 403, { x402Version: X402_VERSION, error: `no valid Ironproof authorization: ${why}`, txHash: t.txHash });
        if (v.decision === null) return refuse("the payment memo carries no Ironproof decision");
        if (v.decision.decision !== "PROCEED") return refuse(`the decision in the memo is ${v.decision.decision}`);
        if (p.payload.dossier === undefined) return refuse("no sealed dossier presented");
        const dir = mkdtempSync(join(tmpdir(), "x402-dossier-"));
        const path = join(dir, "dossier.json");
        writeFileSync(path, JSON.stringify(p.payload.dossier));
        let checks;
        try {
          checks = await recheckAgainstDossier(v.decision, path, t.sender, requireIronproof, keylog);
        } catch (e) {
          return refuse(`dossier unreadable: ${(e as Error).message}`);
        }
        const verdict = overall(checks);
        if (verdict !== "VERIFIED") {
          const bad = checks.filter((c) => c.outcome !== "PASS").map((c) => `${c.name} ${c.outcome}`).join(", ");
          return refuse(`re-check ${verdict}: ${bad}`);
        }
        // The decision must be about THIS payment: same payee, same amount, used once.
        const entry = verdictEntries(p.payload.dossier).find((e) => e.entryHashHex === v.decision?.entryHashHex);
        if (entry === undefined) return refuse("decision not found in the dossier");
        if (entry.action["payee"] !== req.payTo) return refuse("the decision was made for another payee");
        if (BigInt(String(entry.action["amount"])) !== t.microCcd) return refuse("the decision was made for another amount");
        if (spent.has(`decision:${entry.entryHashHex}`)) return refuse("this decision already paid for a service");
        spent.add(`decision:${entry.entryHashHex}`);
      }
      spent.add(t.txHash);
      writeFileSync(spentFile, JSON.stringify([...spent]));
      const settlement = { success: true, txHash: t.txHash, network: NETWORK, payer: t.sender };
      send(res, 200, {
        resource: name,
        result: { subject: "acme-supplies-ltd", sanctioned: false, lists: ["OFAC SDN (demo)", "EU (demo)"] },
        paidBy: t.sender,
        authorizedBy: v.decision === null ? null : { decision: v.decision.decision, entryHash: v.decision.entryHashHex, agentTokenId: v.decision.agentTokenId },
      }, { "x-payment-response": Buffer.from(JSON.stringify(settlement)).toString("base64") });
    })().catch((e: unknown) => send(res, 500, { error: (e as Error).message }));
  }).listen(port, "127.0.0.1", () => console.error(`x402 provider ${name} on 127.0.0.1:${port}, ${price} CCD to ${payTo}`));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  void main();
}
