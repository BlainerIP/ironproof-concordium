// Reads a sealed Ironproof dossier (sceal format) and pulls out what an anchor needs.
// This file trusts NOTHING about the dossier: it only extracts fields. Whether the
// dossier is intact and whether its verdicts follow from their inputs is decided by
// the two independent verifiers that the re-checker runs (see relecteur.ts).

import { readFileSync } from "node:fs";
import type { AnchorRecord, Decision } from "./record.ts";

export interface VerdictEntry {
  readonly seq: number;
  readonly id: string;
  readonly entryHashHex: string;
  readonly policyHashHex: string;
  readonly decision: Decision;
  readonly actionId: string;
  readonly violated: readonly string[];
  readonly action: Readonly<Record<string, unknown>>;
}

export class DossierError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DossierError";
  }
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(o: Record<string, unknown>, k: string, where: string): string {
  const v = o[k];
  if (typeof v !== "string" || v === "") throw new DossierError(`${where}: missing string "${k}"`);
  return v;
}

const DECISIONS: ReadonlySet<string> = new Set(["PROCEED", "BLOCK", "REFUSE"]);

export function loadDossier(path: string): unknown {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (e) {
    throw new DossierError(`cannot read dossier ${path}: ${(e as Error).message}`);
  }
  try {
    return JSON.parse(raw) as unknown;
  } catch (e) {
    throw new DossierError(`dossier ${path} is not JSON: ${(e as Error).message}`);
  }
}

/** Every entry of the dossier that carries a GovGate verdict. Other entries (header) are skipped. */
export function verdictEntries(dossier: unknown): VerdictEntry[] {
  if (!isRecord(dossier)) throw new DossierError("dossier is not an object");
  const entries = dossier["entries"];
  if (!Array.isArray(entries) || entries.length === 0) throw new DossierError("dossier has no entries");
  const out: VerdictEntry[] = [];
  for (const e of entries) {
    if (!isRecord(e)) throw new DossierError("entry is not an object");
    const content = e["content"];
    if (!isRecord(content) || typeof content["decision"] !== "string") continue;
    const where = `entry ${String(e["seq"])}`;
    const decision = content["decision"];
    if (!DECISIONS.has(decision)) throw new DossierError(`${where}: unknown decision ${decision}`);
    const action = content["action"];
    if (!isRecord(action)) throw new DossierError(`${where}: verdict without action`);
    const seq = e["seq"];
    if (typeof seq !== "number" || !Number.isInteger(seq)) throw new DossierError(`${where}: bad seq`);
    out.push({
      seq,
      id: str(e, "id", where),
      entryHashHex: str(e, "entry_hash", where),
      policyHashHex: str(content, "policy_sha3_512", where),
      decision: decision as Decision,
      actionId: str(action, "id", where),
      violated: Array.isArray(content["violated"])
        ? content["violated"].filter((v): v is string => typeof v === "string")
        : [],
      action,
    });
  }
  return out;
}

export function recordFor(
  entry: VerdictEntry,
  agentTokenId: bigint,
  registry: readonly [bigint, bigint],
): AnchorRecord {
  return {
    entryHashHex: entry.entryHashHex,
    policyHashHex: entry.policyHashHex,
    decision: entry.decision,
    agentTokenId,
    registry,
  };
}
