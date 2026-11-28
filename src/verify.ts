// The re-checker's comparisons, with no network and no process spawning, so each one
// can be made to fail on purpose in the tests.
//
// Three states, never two: a check that could not run is NOT_CHECKED, never PASS.

import type { AnchorRecord } from "./record.ts";
import type { VerdictEntry } from "./dossier.ts";

export type Outcome = "PASS" | "FAIL" | "NOT_CHECKED";

export interface Check {
  readonly name: string;
  readonly outcome: Outcome;
  readonly detail: string;
}

export interface AgentInfo {
  readonly ownerAccount: string;
  readonly status: string;
}

export function compareAnchor(
  record: AnchorRecord,
  entries: readonly VerdictEntry[],
  chainSender: string,
  expectedRegistry: readonly [bigint, bigint],
  agent: AgentInfo | null,
): Check[] {
  const checks: Check[] = [];
  const matches = entries.filter((e) => e.entryHashHex === record.entryHashHex);
  const entry = matches.length === 1 ? matches[0] : undefined;

  checks.push(
    entry === undefined
      ? {
          name: "entry-in-dossier",
          outcome: "FAIL",
          detail:
            matches.length === 0
              ? "no verdict entry in this dossier has the anchored entry hash"
              : `${matches.length} entries share the anchored hash`,
        }
      : { name: "entry-in-dossier", outcome: "PASS", detail: `entry seq ${entry.seq}, action ${entry.actionId}` },
  );

  if (entry === undefined) {
    checks.push({ name: "decision-matches", outcome: "NOT_CHECKED", detail: "no matching entry" });
    checks.push({ name: "policy-matches", outcome: "NOT_CHECKED", detail: "no matching entry" });
  } else {
    checks.push(
      entry.decision === record.decision
        ? { name: "decision-matches", outcome: "PASS", detail: record.decision }
        : { name: "decision-matches", outcome: "FAIL", detail: `chain says ${record.decision}, dossier says ${entry.decision}` },
    );
    checks.push(
      entry.policyHashHex === record.policyHashHex
        ? { name: "policy-matches", outcome: "PASS", detail: `policy ${record.policyHashHex.slice(0, 16)}…` }
        : { name: "policy-matches", outcome: "FAIL", detail: "anchored policy digest differs from the dossier's" },
    );
  }

  const sameRegistry =
    record.registry[0] === expectedRegistry[0] && record.registry[1] === expectedRegistry[1];
  checks.push({
    name: "registry-expected",
    outcome: sameRegistry ? "PASS" : "FAIL",
    detail: `record names <${record.registry[0]},${record.registry[1]}>, expected <${expectedRegistry[0]},${expectedRegistry[1]}>`,
  });

  if (agent === null) {
    checks.push({ name: "sender-owns-agent", outcome: "NOT_CHECKED", detail: "agent registry not reached" });
    checks.push({ name: "agent-active", outcome: "NOT_CHECKED", detail: "agent registry not reached" });
  } else {
    checks.push(
      agent.ownerAccount === chainSender
        ? { name: "sender-owns-agent", outcome: "PASS", detail: `agent ${record.agentTokenId} owned by the sender ${chainSender}` }
        : { name: "sender-owns-agent", outcome: "FAIL", detail: `sender ${chainSender} is not the agent owner ${agent.ownerAccount}` },
    );
    checks.push({
      name: "agent-active",
      outcome: agent.status === "Active" ? "PASS" : "FAIL",
      detail: `registry status ${agent.status}`,
    });
  }
  return checks;
}

/** VERIFIED only if every check passed; any FAIL refutes; otherwise incomplete. */
export function overall(checks: readonly Check[]): "VERIFIED" | "REFUTED" | "INCOMPLETE" {
  if (checks.length === 0) return "INCOMPLETE";
  if (checks.some((c) => c.outcome === "FAIL")) return "REFUTED";
  if (checks.some((c) => c.outcome === "NOT_CHECKED")) return "INCOMPLETE";
  return "VERIFIED";
}
