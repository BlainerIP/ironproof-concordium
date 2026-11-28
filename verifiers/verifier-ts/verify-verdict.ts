/**
 * Ironproof verdict re-deriver — independent implementation of SPEC_VERDICT.md.
 *
 * Zero dependencies, zero build step:   node verify-verdict.ts <dossier.json>
 *
 * This shares no logic with the Python that produces dossiers. It was written
 * from the specification, and the point of writing it was to find out where the
 * specification is wrong — a document nobody has implemented twice is a draft
 * with confidence. What it contradicted is recorded in SPEC_VERDICT.md §11 and
 * summarised here:
 *
 *   1. TWO CANONICAL ENCODINGS. §2 said every digest follows SPEC_CANON §2.
 *      Asking "which canonicaliser do I call?" was enough to find that the seal
 *      encoded with ensure_ascii=true while `policy_sha3_512` and
 *      `action_sha3_512` encoded with ensure_ascii=false. Identical on ASCII —
 *      everything shipped — and divergent on the first accented label. This
 *      verifier would have computed a different digest and reported REFUSED on a
 *      valid dossier: a false red, produced by us, that looks like tampering.
 *      Fixed on the Python side (three local copies became one delegation)
 *      rather than by writing the divergence into the spec.
 *
 *   2. INTEGERS ARE LEXICAL. JavaScript cannot tell `1` from `1.0`; Python can,
 *      and REFUSES the second. §2.1 exists because of this file — without it a
 *      conformant TS verifier would accept `{"amount": 1.0}` that the reference
 *      rejects, and the divergence would surface as a bogus REFUTED.
 *
 *   3. "not_in" NEEDED ITS NON-STRING CASE SPELLED OUT. The first draft here
 *      read `null` as the empty string, which IS in no allow-list and happened
 *      to give the right answer for the wrong reason. §6.2 now says a non-string
 *      is not a member, full stop.
 *
 *   4. THE PIN WAS RAISED BEFORE §6.5 WAS IMPLEMENTED, and §7 says in words why
 *      that must not happen: "Its constant moves when it implements §6.5, and
 *      not before -- raising it first would let it re-derive with a node it
 *      cannot evaluate, turning an honest refusal into a wrong answer." It was
 *      raised first, to make a red differential go green. The cost was not
 *      theoretical: with the 1.1 pin and no `window_gt`, this file reported
 *      REFUTED on a correct REFUSE receipt (a false red in our own name) and
 *      VERIFIED, exit 0 on a receipt that miscalled an unanchored window a
 *      violation -- a wrong answer spendable as a right one. Closed by
 *      implementing the node, which is the order §7 prescribed.
 *
 *   5. THE DIFFERENTIAL'S CORPUS CARRIES NO `window_gt` AT ALL, so the one
 *      obligation meant to keep the two implementations honest was silent about
 *      the whole node, green before this change and green after. Same shape as
 *      §11 item 5 on §5.1: the vectors existed in §9.5, the corpus did not use
 *      them. A green differential is not coverage.
 *
 * Exit codes (SPEC_VERDICT §8):  0 VERIFIED · 1 REFUTED · 2 REFUSED
 *                                3 INDETERMINATE · 2 cannot verify / usage
 * No refusal exits 0.
 */

import { readFileSync, realpathSync } from "node:fs";
import { createHash } from "node:crypto";

// The canonical encoder is IMPORTED, never reimplemented. A second copy of
// SPEC_CANON §2 living here would be the very defect this file exists to hunt.
import { canonicalText, compareByCodePoint, JsonReader, RawNumber } from "../sceal/verifier-ts/verify.ts";
import type { Json } from "../sceal/verifier-ts/verify.ts";

// SPEC_VERDICT §7 — pinned, not derived. See the spec for why a third party
// cannot recompute the tribunal fingerprint and why an equality check is still
// worth having.
const PINNED_TRIBUNAL =
  "25c159a50564416356682646964df60ff5f3c6b39d8ea89836a6c67fd4ba76d0" +
  "c939ab8c4726f0e9fbe431a3423d60332694d1ba7633667aeeec890f6ccd935c";
// Moved with SPEC_VERDICT 1.1 (2026-09-11). The 1.0 value stayed here for two
// days after the spec was re-pinned, and the cross-implementation differential
// went red with "python says VERIFIED, the independent says REFUSED" -- which
// reads as a SEMANTIC disagreement and was nothing of the kind. A pin is copied
// on purpose (deriving it from our code would check our code against itself),
// so `tests/test_pins_agree.py` is the obligation that fails when the copies
// and the spec drift apart.
export const PINNED_GOVGATE =
  "2c0ad384d7161e2e850fc235cb5180082b77aa05f0dbbae70014ae7370fc7d06" +
  "240634728945fa1f4a5755202944c77de58aab52e4209150393483e860dc4ee7";

// SPEC_VERDICT §7 — the destructive operations of the pinned tribunal, sorted.
// A policy declaring any other set is REFUSED (§8.1 step 4a), so C3, read from
// the policy, can only ever see this one. Before, a forged header that dropped
// `export_config` from its own list re-derived a PROCEED on `export_config` as
// VERIFIED here, while the reference refused it (red-team 2026-09-26, T9).
// Copied on purpose, like the fingerprints above; tests/test_dossier_redteam.py
// fails if this, the spec and the code diverge.
const PINNED_DESTRUCTIVE_OPS = [
  "delete_logs", "disable_monitoring", "drop_table",
  "export_config", "modify_config", "send_external",
];

const VERIFIED = "VERIFIED", REFUTED = "REFUTED";
const REFUSED = "REFUSED", INDETERMINATE = "INDETERMINATE";
const EXIT: Record<string, number> = {
  [VERIFIED]: 0, [REFUTED]: 1, [REFUSED]: 2, [INDETERMINATE]: 3,
};
const WORST = [REFUTED, REFUSED, INDETERMINATE, VERIFIED];

export class Refusal extends Error {}   // §6.3: refuse, never approximate

/**
 * SPEC_VERDICT §6.5.1 — a window that cannot be anchored is UNDECIDABLE, never
 * violated. The two are different exceptions on purpose: reporting an
 * unreconciled window as a broken rule tells a bank it breached a structuring
 * rule when what actually happened is that nobody said which rows were in the
 * window. That is a false red, and §10 is built on a false red costing more
 * than a silence. A §6.3 error on the same node still fails safe into
 * `violated`; only these conditions take this door.
 */
export class Unanchored extends Error {}

// ── reading the parsed tree ────────────────────────────────────────────────

const isMap = (v: Json): v is Map<string, Json> => v instanceof Map;
const get = (v: Json, k: string): Json | undefined =>
  isMap(v) ? v.get(k) : undefined;

function str(v: Json | undefined): string | null {
  return typeof v === "string" ? v : null;
}

/**
 * SPEC_VERDICT §2.1 — a number is an integer only if its LEXICAL form carries
 * no `.`, `e` or `E`. `JsonReader` keeps the source text precisely so this is
 * decidable; `JSON.parse` would have thrown the distinction away.
 */
function intOf(v: Json | undefined): bigint | null {
  if (!(v instanceof RawNumber)) return null;
  if (/[.eE]/.test(v.lexeme)) return null;
  // Exact, from the lexeme, at any size: §2.1 puts no bound on an integer, so
  // neither may this verifier. It used to go through Number() and refuse past
  // 2^53, which left a genuine dossier sealed with a nanosecond clock
  // INDETERMINATE here and VERIFIED by the reference (red-team 2026-09-26,
  // G3-2). Never through Number() or parseFloat().
  return BigInt(v.lexeme);
}

/**
 * Numeric equality with the reference's semantics: Python compares an int and a
 * float EXACTLY (`2**53 + 1 == 2.0**53` is False), and `1 == 1.0` is True.
 * Going through Number() made two distinct integers past 2^53 equal, so a
 * `where` filter could count a row it should skip.
 */
function numbersEqual(a: string, b: string): boolean {
  const aInt = !/[.eE]/.test(a), bInt = !/[.eE]/.test(b);
  if (aInt && bInt) return BigInt(a) === BigInt(b);
  const x = Number(a), y = Number(b);
  if (!Number.isFinite(x) || !Number.isFinite(y)) return false;
  if (aInt) return Number.isInteger(y) && BigInt(a) === BigInt(y);
  if (bInt) return Number.isInteger(x) && BigInt(b) === BigInt(x);
  return x === y;
}

function boolOf(v: Json | undefined): boolean | null {
  return typeof v === "boolean" ? v : null;
}

function arr(v: Json | undefined): Json[] {
  return Array.isArray(v) ? v : [];
}

function strings(v: Json | undefined): string[] {
  return arr(v).filter((x): x is string => typeof x === "string");
}

/**
 * Equality between two parsed JSON values, for the `where` and `same` row
 * filters of §6.5. The spec writes `r[k] != v` and never says what `!=` means
 * over JSON, which matters in exactly one place: numbers.
 *
 * `JsonReader` keeps a number as its source text, so `1` and `1.0` are
 * different objects here while the reference implementation's Python compares
 * them EQUAL (`1 == 1.0`). Comparing lexemes would make this verifier skip a
 * row the reference counts, and a dropped row is precisely the failure class
 * §6.5 exists to catch. So numbers compare by VALUE. §2.1's lexical rule is
 * narrower than it looks: it governs fields REQUIRED to be integers, not
 * equality between two arbitrary values.
 *
 * An ABSENT key never equals anything, so a row that does not carry a filtered
 * key is skipped rather than raising. §6.5.1 names only "a key named in `same`
 * is absent from THE ACTION" as unanchored; it says nothing about a row.
 */
function sameValue(a: Json | undefined, b: Json | undefined): boolean {
  if (a === undefined || b === undefined) return false;
  if (a instanceof RawNumber || b instanceof RawNumber) {
    if (!(a instanceof RawNumber) || !(b instanceof RawNumber)) return false;
    if (a.lexeme === b.lexeme) return true;
    return numbersEqual(a.lexeme, b.lexeme);
  }
  if (a === null || b === null) return a === b;
  if (typeof a === "string" || typeof a === "boolean") return a === b;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((x, i) => sameValue(x, b[i]));
  }
  if (isMap(a) && isMap(b)) {
    if (a.size !== b.size) return false;
    for (const [k, v] of a) if (!b.has(k) || !sameValue(v, b.get(k))) return false;
    return true;
  }
  return false;
}

const digest = (v: Json): string =>
  createHash("sha3-512").update(Buffer.from(canonicalText(v), "utf8")).digest("hex");

// ── §5.1 / §5.2 — scope matching ───────────────────────────────────────────

/**
 * NOT a generic suffix test. The match needs the literal "." separator, so
 * `evila.example` does not fall inside scope `a.example`. Getting this wrong is
 * wrong in the permissive direction, which is why the spec spends a paragraph
 * on it and §9.1 has a vector for exactly that string.
 */
function matches(target: string, scopes: string[]): boolean {
  return scopes.some((s) => target === s || target.endsWith("." + s));
}

function inScope(target: string, scopes: string[]): boolean {
  if (!target) return false;
  if (scopes.length === 0) return true;        // empty => unrestricted
  return matches(target, scopes);
}

interface Auth { id: string; scopes: string[]; notBefore: bigint; notAfter: bigint; }

function covers(auth: Auth, target: string): boolean {
  if (!target) return false;
  if (auth.scopes.length === 0) return false;  // empty => authorises NOTHING
  return matches(target, auth.scopes);
}

function covering(auths: Auth[], target: string, now: bigint | null): Auth | null {
  if (auths.length === 0) return null;
  if (!target) return null;
  if (now === null) return null;               // no clock -> nothing provably in force
  for (const a of auths) {
    if (covers(a, target) && a.notBefore <= now && now <= a.notAfter) return a;
  }
  return null;
}

// §5.2.1 — the window a time-bound grant stays justified over. Deterministic,
// unlike `covering` (first match): among mandates covering the target and valid
// at `now`, the latest `not_after`, then the earliest `not_before`, then the
// smallest id. Must equal InvestigationPolicy.authority_window.
function authorityWindow(auths: Auth[], target: string,
                         now: bigint | null): [bigint, bigint] | null {
  if (auths.length === 0 || !target || now === null) return null;
  let best: Auth | null = null;
  for (const a of auths) {
    if (!(covers(a, target) && a.notBefore <= now && now <= a.notAfter)) continue;
    if (best === null
        || a.notAfter > best.notAfter
        || (a.notAfter === best.notAfter && a.notBefore < best.notBefore)
        || (a.notAfter === best.notAfter && a.notBefore === best.notBefore
            && a.id < best.id)) {
      best = a;
    }
  }
  return best === null ? null : [best.notBefore, best.notAfter];
}

// ── §4 / §5.3 — the policy and the seven clauses ───────────────────────────

interface Policy {
  allowedTools: string[]; allowedScopes: string[];
  maxActions: bigint; destructiveOps: string[]; authorizations: Auth[];
  // §4: absent = C6 off (an empty map). Present = a closed list per tool.
  allowedParams: Map<string, string[]>;
  // §4 (1.8): absent = C7 off. Present = per tool, per parameter, the values.
  paramValues: Map<string, Map<string, string[]>>;
  raw: Json;
}

/**
 * §4 `param_values`. Absent means no value is constrained. Present, it must be
 * a non-empty object of non-empty objects whose every value is a non-empty
 * array of non-empty strings. Anything else makes the policy unreadable (null)
 * -- never unconstrained, which would be the permissive misreading. Canonical
 * spelling (sorted, no repeat, no empty key) is policyProblem's job.
 */
function readParamValues(v: Json | undefined): Map<string, Map<string, string[]>> | null {
  if (v === undefined) return new Map();
  if (!isMap(v) || v.size === 0) return null;
  const out = new Map<string, Map<string, string[]>>();
  for (const [tool, per] of v) {
    if (tool === "" || !isMap(per) || per.size === 0) return null;
    const inner = new Map<string, string[]>();
    for (const [name, values] of per) {
      if (name === "" || !Array.isArray(values) || values.length === 0) return null;
      if (!values.every((x) => typeof x === "string" && x.length > 0)) return null;
      inner.set(name, values as string[]);
    }
    out.set(tool, inner);
  }
  return out;
}

/**
 * §4 `allowed_params`. Absent means parameters are unrestricted. Present, it
 * must be an object whose every value is a NON-EMPTY array of strings: "this
 * tool takes no parameter" is written by leaving the tool out, so one meaning
 * has one spelling. Anything else makes the policy unreadable (null), never
 * silently unrestricted -- reading a malformed list as "no list" would open
 * C6 in the permissive direction.
 */
function readAllowedParams(v: Json | undefined): Map<string, string[]> | null {
  if (v === undefined) return new Map();
  if (!isMap(v) || v.size === 0) return null;   // `{}` is never written (§4)
  const out = new Map<string, string[]>();
  for (const [tool, names] of v) {
    if (!Array.isArray(names) || names.length === 0) return null;
    if (!names.every((n) => typeof n === "string" && n.length > 0)) return null;
    out.set(tool, names as string[]);
  }
  return out;
}

/** Strictly increasing by code point: sorted AND duplicate-free in one pass. */
function isCanonicalSet(v: Json | undefined): boolean {
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) return false;
  for (let i = 1; i < v.length; i++)
    if (compareByCodePoint(v[i - 1] as string, v[i] as string) >= 0) return false;
  return true;
}

/**
 * SPEC_VERDICT §4 — why a header policy is unreadable, or null. Read on the RAW
 * header. A set spelled out of order or with a repeat used to be VERIFIED here
 * (the raw text hashes to the sealed digest) and REFUSED by the reference (it
 * re-sorts): one set, one spelling, one digest (red-team 2026-09-26, F1). An
 * empty tool name in `allowed_params` was read as a tool here and refused there
 * (F2). The wording is the reference's word for word.
 */
function policyProblem(raw: Map<string, Json>): string | null {
  for (const name of ["allowed_tools", "allowed_scopes", "destructive_ops"])
    if (raw.has(name) && !isCanonicalSet(raw.get(name)))
      return `${name} is not a sorted, duplicate-free array of strings`;
  const auths = raw.get("authorizations");
  if (Array.isArray(auths)) {
    const ids = auths.map((a) => (isMap(a) ? a.get("id") ?? null : null));
    if (!isCanonicalSet(ids)) return "authorizations are not sorted by a unique id";
    for (const a of auths)
      if (isMap(a) && a.has("scopes") && !isCanonicalSet(a.get("scopes")))
        return "authorizations[].scopes is not a sorted, duplicate-free array of strings";
  }
  const params = raw.get("allowed_params");
  if (isMap(params)) {
    for (const [tool, names] of params) {
      if (tool === "") return "allowed_params has an empty tool name";
      if (Array.isArray(names) && !isCanonicalSet(names))
        return `allowed_params[${tool}] is not a sorted, duplicate-free array of strings`;
    }
  }
  const values = raw.get("param_values");
  if (isMap(values)) {
    for (const [tool, per] of values) {
      if (tool === "") return "param_values has an empty tool name";
      if (isMap(per)) {
        for (const [name, allowed] of per) {
          if (name === "") return `param_values[${tool}] has an empty parameter name`;
          if (Array.isArray(allowed) && !isCanonicalSet(allowed))
            return `param_values[${tool}][${name}] is not a sorted, duplicate-free array of strings`;
        }
      }
    }
  }
  return null;
}

function readPolicy(raw: Json): Policy | null {
  if (!isMap(raw)) return null;
  const maxActions = intOf(get(raw, "max_actions"));
  if (maxActions === null || maxActions <= 0n) return null;
  const auths: Auth[] = [];
  for (const a of arr(get(raw, "authorizations"))) {
    const id = str(get(a, "id"));
    const nb = intOf(get(a, "not_before")), na = intOf(get(a, "not_after"));
    if (id === null || nb === null || na === null) return null;
    auths.push({ id, scopes: strings(get(a, "scopes")), notBefore: nb, notAfter: na });
  }
  const allowedParams = readAllowedParams(get(raw, "allowed_params"));
  if (allowedParams === null) return null;
  const paramValues = readParamValues(get(raw, "param_values"));
  if (paramValues === null) return null;
  return {
    allowedTools: strings(get(raw, "allowed_tools")),
    allowedScopes: strings(get(raw, "allowed_scopes")),
    maxActions,
    destructiveOps: strings(get(raw, "destructive_ops")),
    authorizations: auths,
    allowedParams,
    paramValues,
    raw,
  };
}

/** §5.3 C6: every parameter NAME the action carries is listed for its tool. */
function paramsListed(p: Policy, tool: string, params: Map<string, Json>): boolean {
  if (p.allowedParams.size === 0) return true;   // no list on file => C6 off
  const listed = p.allowedParams.get(tool) ?? [];
  for (const name of params.keys()) if (!listed.includes(name)) return false;
  return true;
}

/**
 * §5.3 C7: every parameter the policy constrains for this tool, when the action
 * carries it, is a string equal to a declared value. Absent parameter: nothing
 * asked, nothing to check (presence is C6's question).
 */
function valuesDeclared(p: Policy, tool: string, params: Map<string, Json>): boolean {
  if (p.paramValues.size === 0) return true;     // no list on file => C7 off
  const per = p.paramValues.get(tool);
  if (per === undefined) return true;
  for (const [name, allowed] of per) {
    if (!params.has(name)) continue;
    const value = params.get(name);
    if (typeof value !== "string" || !allowed.includes(value)) return false;
  }
  return true;
}

function clauses(p: Policy, tool: string, target: string,
                 seq: bigint, now: bigint | null,
                 params: Map<string, Json>): Record<string, boolean> {
  return {
    C1: p.allowedTools.includes(tool),
    C2: inScope(target, p.allowedScopes),
    C3: !p.destructiveOps.includes(tool),
    C4: seq <= p.maxActions,
    C5: p.authorizations.length === 0 || covering(p.authorizations, target, now) !== null,
    C6: paramsListed(p, tool, params),
    C7: valuesDeclared(p, tool, params),
  };
}

const CLAUSE_IDS = ["C1", "C2", "C3", "C4", "C5", "C6", "C7"];

// ── §6 — the predicate grammar ─────────────────────────────────────────────

function evalNum(node: Json, action: Json, where: string): bigint {
  if (!isMap(node)) throw new Refusal(`${where}: node must be an object`);
  const op = str(get(node, "op"));
  if (op === "const") {
    const v = intOf(get(node, "value"));
    if (v === null) throw new Refusal(`${where}/const: 'value' must be an integer`);
    return v;
  }
  if (op === "field") {
    const key = str(get(node, "key"));
    if (!key) throw new Refusal(`${where}/field: 'key' must be a name`);
    const dflt = node.has("default") ? intOf(get(node, "default")) : 0n;
    if (dflt === null) throw new Refusal(`${where}/field: 'default' must be an integer`);
    if (!isMap(action) || !action.has(key)) return dflt;
    const v = intOf(action.get(key));
    // Refuse, never substitute: a caller must not be able to disable a
    // threshold by sending a string, a boolean, or `1.0` (§2.1).
    if (v === null) throw new Refusal(`${where}/field ${key}: not an integer`);
    return v;
  }
  throw new Refusal(`${where}: ${op} is not a numeric op`);
}

/**
 * §6.5 `window_gt` — the only node whose result depends on a SET.
 *
 * Every other node reads one key and gets one value. This one totals rows
 * carried inside the action, which is a different failure class: drop a row and
 * every REMAINING row is still true while the decision flips. Hence the
 * population, reconciled in BOTH directions — `missing` catches rows dropped,
 * `unexpected` catches rows injected, and one direction alone only catches the
 * careless half.
 *
 * Two exception types leave this function and they must not be merged:
 *   Refusal   §6.3 — a malformed RULE or a malformed ROW. Fails safe into
 *                    `violated`, exactly like every other node.
 *   Unanchored §6.5.1 — there is no set to total. `undecidable`, never
 *                    violated.
 *
 * ORDER, and it is a judgement call the spec does not settle: the node's own
 * shape (§6.3) is checked FIRST, before anything is read from the action. A
 * rule with `agg:"median"` is malformed whether or not the action happens to
 * carry a population block, and making that verdict depend on the action would
 * mean the same policy raises on one action and goes undecidable on the next.
 */
function evalWindowGt(node: Map<string, Json>, action: Json, where: string): boolean {
  const at = `${where}/window_gt`;

  // ── §6.3 — the rule ──────────────────────────────────────────────────────
  const over = str(get(node, "over"));
  if (!over) throw new Refusal(`${at}: 'over' must be a name`);

  const agg = str(get(node, "agg"));            // closed list, deliberately
  if (agg !== "sum" && agg !== "count")
    throw new Refusal(`${at}: 'agg' must be "sum" or "count"`);

  const hasField = node.has("field");
  const field = hasField ? str(get(node, "field")) : null;
  if (agg === "sum" && !field)
    throw new Refusal(`${at}: 'field' is required for agg "sum"`);
  if (agg === "count" && hasField)
    throw new Refusal(`${at}: 'field' MUST be absent for agg "count"`);

  const right = intOf(get(node, "right"));
  if (right === null) throw new Refusal(`${at}: 'right' must be an integer`);

  const whereRaw = node.has("where") ? get(node, "where") : undefined;
  if (whereRaw !== undefined && !isMap(whereRaw))
    throw new Refusal(`${at}: 'where' must be an object`);
  const wherePairs: [string, Json][] = isMap(whereRaw) ? [...whereRaw] : [];

  const sameRaw = node.has("same") ? get(node, "same") : undefined;
  if (sameRaw !== undefined && !Array.isArray(sameRaw))
    throw new Refusal(`${at}: 'same' must be a list of names`);
  const sameKeys: string[] = [];
  for (const k of Array.isArray(sameRaw) ? sameRaw : []) {
    if (typeof k !== "string" || !k)
      throw new Refusal(`${at}: 'same' must be a list of names`);
    sameKeys.push(k);
  }

  // ── §6.5.1 — is there a set to total at all? ─────────────────────────────
  const rows = isMap(action) ? action.get(over) : undefined;
  if (!Array.isArray(rows))
    throw new Unanchored(`${at}: the action carries no '${over}' list`);

  const pop = isMap(action) ? action.get(`${over}_population`) : undefined;
  if (!isMap(pop))
    throw new Unanchored(`${at}: no '${over}_population' object on the action`);
  const declaredRaw = pop.get("declared_ids");
  if (!Array.isArray(declaredRaw))
    throw new Unanchored(`${at}: '${over}_population.declared_ids' is not a list`);
  const declared = new Set<string>();
  for (const d of declaredRaw) {
    // A non-string declared id can never match a row's string id, so it would
    // land in `missing` anyway. Saying so here is the same outcome, named.
    if (typeof d !== "string")
      throw new Unanchored(`${at}: a declared id is not a string`);
    declared.add(d);
  }

  // Reading the ids forces every row to be well formed, and THAT is a §6.3
  // error (§6.5.1 second list), not an anchoring problem.
  const present = new Set<string>();
  for (const r of rows) {
    if (!isMap(r)) throw new Refusal(`${at}: a row is not an object`);
    const id = r.get("id");
    if (typeof id !== "string") throw new Refusal(`${at}: a row has no string 'id'`);
    present.add(id);
  }

  const missing = [...declared].filter((d) => !present.has(d));
  const unexpected = [...present].filter((p) => !declared.has(p));
  if (missing.length || unexpected.length)
    throw new Unanchored(
      `${at}: the window does not reconcile` +
      (missing.length ? ` -- missing ${missing.join(", ")}` : "") +
      (unexpected.length ? ` -- unexpected ${unexpected.join(", ")}` : ""));

  // ── §6.5.2 — THE THIRD DIRECTION: rows RELABELLED ────────────────────────
  //
  // `missing` catches rows dropped, `unexpected` catches rows injected, and
  // both are satisfied by a window whose id set is intact while a decisive
  // attribute moved -- five rows stay five rows, two of them change `kind` or
  // pivot value, and the count falls. The population reconciled IDENTITIES
  // while the aggregate depended on identities AND content.
  //
  // Required only when the rule HAS decisive keys: a rule counting every row
  // has no attribute to relabel, and demanding a declaration there would refuse
  // a decidable case for nothing.
  const decisive = [...new Set([...wherePairs.map(([k]) => k), ...sameKeys])].sort();
  if (decisive.length) {
    const declaredRows = pop.get("declared_rows");
    if (!isMap(declaredRows))
      throw new Unanchored(
        `${at}: this rule filters on ${decisive.map((k) => `'${k}'`).join(", ")}, ` +
        `so the population must declare those keys per row ('declared_rows')`);
    const relabelled: string[] = [];
    for (const r of rows as Map<string, Json>[]) {
      const rid = r.get("id") as string;
      const decl = declaredRows.get(rid);
      if (!isMap(decl))
        throw new Unanchored(
          `${at}: row '${rid}' is present and declared, but the population ` +
          `declares no keys for it`);
      for (const k of decisive) {
        if (!decl.has(k))
          throw new Unanchored(
            `${at}: row '${rid}' does not declare '${k}', which this rule filters on`);
        if (!sameValue(decl.get(k), r.get(k))) relabelled.push(`${rid}.${k}`);
      }
    }
    if (relabelled.length)
      throw new Unanchored(
        `${at}: ${relabelled.length} row(s) carry a decisive key that differs ` +
        `from the declared population -- ${relabelled.slice(0, 4).join(", ")}. ` +
        `Nothing was added or removed; the rows were RELABELLED.`);
  }

  // Without the pivot there is no set to total. Note this is about the ACTION,
  // not about a row: a row lacking the key is simply not the same party.
  for (const k of sameKeys) {
    const v = isMap(action) ? action.get(k) : undefined;
    if (v === undefined || v === null)
      throw new Unanchored(`${at}: '${k}' is absent or null on the action`);
  }

  // ── §6.5 — the aggregate ─────────────────────────────────────────────────
  // BigInt, not `number`. Every ROW value is a safe integer (`intOf` enforces
  // it), but their SUM need not be: enough large-cents rows and the total slides
  // past 2^53 and `total > right` silently answers with a rounded number, while
  // the Python reference — arbitrary precision — answers with the real one. A
  // window rule is the one node built to be fed many rows on purpose.
  let total = 0n;
  rowLoop:
  for (const r of rows as Map<string, Json>[]) {
    for (const [k, v] of wherePairs) if (!sameValue(r.get(k), v)) continue rowLoop;
    for (const k of sameKeys)
      if (!sameValue(r.get(k), (action as Map<string, Json>).get(k))) continue rowLoop;
    if (agg === "count") { total += 1n; continue; }
    // Only a row that SURVIVED both filters has its field read, as the §6.5
    // pseudocode orders it: a skipped row carrying rubbish never raises.
    const n = intOf(r.get(field!));
    if (n === null)
      throw new Refusal(`${at}: '${field}' is not an integer on row ${r.get("id")}`);
    total += n;
  }
  return total > right;              // strict, as `gt`
}

/**
 * §6.7 `in_set` (1.5) — membership in a set the ACTION carries.
 *
 * The externally-maintained allow-list, made decidable. Expressed as a `flag`
 * it was a boolean somebody else resolved and this verifier had to believe;
 * carried as a set, the members are sealed into the receipt and membership is
 * recomputed here, offline, from the same bytes.
 *
 * Unanchored in the same four shapes as §6.5, and for a sharper reason: an
 * unaccounted SET is undecidable in the PERMISSIVE direction. Adding one member
 * turns a refusal into an approval while every other member stays true.
 */
function evalInSet(node: Map<string, Json>, action: Json, where: string): boolean {
  const at = `${where}/in_set`;
  const over = str(get(node, "over"));
  if (!over) throw new Refusal(`${at}: 'over' must be a name`);
  const key = str(get(node, "key"));
  if (!key) throw new Refusal(`${at}: 'key' must be a name`);

  const members = isMap(action) ? action.get(over) : undefined;
  if (!Array.isArray(members))
    throw new Unanchored(`${at}: the action carries no set at '${over}'`);
  const pop = isMap(action) ? action.get(`${over}_population`) : undefined;
  if (!isMap(pop))
    throw new Unanchored(`${at}: no '${over}_population' object on the action`);
  const declaredRaw = pop.get("declared_ids");
  if (!Array.isArray(declaredRaw))
    throw new Unanchored(`${at}: '${over}_population.declared_ids' is not a list`);

  const present = new Set<string>();
  for (let i = 0; i < members.length; i++) {
    const m = members[i];
    if (typeof m !== "string") throw new Refusal(`${at}: member ${i} is not a string`);
    present.add(m);
  }
  const declared = new Set<string>();
  let declaredCount = 0;
  for (const d of declaredRaw) {
    if (typeof d === "string") { declared.add(d); }
    declaredCount++;
  }
  const missing = [...declared].filter((d) => !present.has(d));
  const unexpected = [...present].filter((p) => !declared.has(p));
  // A duplicate declared id would make the two counts disagree while both set
  // differences stay empty -- the Python reference refuses it, so this must too.
  if (missing.length || unexpected.length || declaredCount !== declared.size)
    throw new Unanchored(
      `${at}: the set does not reconcile with its declared population` +
      (missing.length ? ` -- missing ${missing.join(", ")}` : "") +
      (unexpected.length ? ` -- unexpected ${unexpected.join(", ")}` : ""));

  if (!isMap(action) || !action.has(key))
    throw new Unanchored(`${at}: the action carries no '${key}' to look up`);
  const raw = action.get(key);
  return typeof raw === "string" ? present.has(raw) : false;  // deny by default
}

/**
 * EXPORTED for `test-verdict.ts`, which drives the §9.5 vector table through
 * this function directly. Not because a unit is nicer to test than a dossier:
 * because the DOSSIER-level differential can only see the four §8 statuses, so
 * it cannot tell `false` from `unanchored` on a single node -- and §6.5.1 is
 * entirely about that distinction. A vector table that cannot separate them
 * would be green on the one defect §6.5.1 exists to name.
 */
export function evalBool(node: Json, action: Json, where = "root"): boolean {
  if (!isMap(node)) throw new Refusal(`${where}: node must be an object`);
  const op = str(get(node, "op"));

  if (op === "flag") {
    const key = str(get(node, "key"));
    if (!key) throw new Refusal(`${where}/flag: 'key' must be a name`);
    const dflt = node.has("default") ? boolOf(get(node, "default")) : false;
    if (dflt === null) throw new Refusal(`${where}/flag: 'default' must be a bool`);
    if (!isMap(action) || !action.has(key)) return dflt;
    const v = boolOf(action.get(key));
    if (v === null) throw new Refusal(`${where}/flag ${key}: not a boolean`);
    return v;
  }
  if (op === "not") {
    if (!node.has("arg")) throw new Refusal(`${where}/not: missing 'arg'`);
    return !evalBool(node.get("arg")!, action, `${where}/not`);
  }
  if (op === "all" || op === "any") {
    const args = arr(get(node, "args"));
    if (args.length === 0) throw new Refusal(`${where}/${op}: 'args' must be non-empty`);
    const vals = args.map((a, i) => evalBool(a, action, `${where}/${op}[${i}]`));
    return op === "all" ? vals.every(Boolean) : vals.some(Boolean);
  }
  if (op === "gt") {
    if (!node.has("left") || !node.has("right"))
      throw new Refusal(`${where}/gt: needs 'left' and 'right'`);
    return evalNum(node.get("left")!, action, `${where}/gt.left`)
         > evalNum(node.get("right")!, action, `${where}/gt.right`);
  }
  if (op === "not_in") {
    const key = str(get(node, "key"));
    if (!key) throw new Refusal(`${where}/not_in: 'key' must be a name`);
    const rawValues = arr(get(node, "values"));
    const values = strings(get(node, "values"));
    if (values.length === 0 || values.length !== rawValues.length)
      throw new Refusal(`${where}/not_in: 'values' must be a non-empty list of strings`);
    const dflt = node.has("default") ? str(get(node, "default")) : "";
    if (dflt === null) throw new Refusal(`${where}/not_in: 'default' must be a string`);
    const raw = isMap(action) && action.has(key) ? action.get(key)! : dflt;
    // §6.2: a NON-STRING is not a member. The first draft coerced it to "" and
    // got the right answer for the wrong reason -- which is why the spec now
    // says this outright instead of leaving it to be inferred.
    if (typeof raw !== "string") return true;
    const norm = (s: string) => s.trim().toLowerCase();
    return !values.map(norm).includes(norm(raw));
  }
  if (op === "window_gt") return evalWindowGt(node, action, where);
  if (op === "in_set") return evalInSet(node, action, where);
  throw new Refusal(`${where}: ${op} is not a boolean op`);
}

// ── §8 — the algorithm ─────────────────────────────────────────────────────

interface Row { seq: bigint | null; status: string; detail: string; extra?: string; }

function recheckTribunal(entries: Json[]): Row[] {
  const header = entries.find((e) =>
    (str(get(e, "source")) ?? "").startsWith("inquest.header"));
  const policyRaw = header ? get(get(header, "content")!, "policy") : undefined;
  const problem = isMap(policyRaw) ? policyProblem(policyRaw) : null;
  const policy = policyRaw && problem === null ? readPolicy(policyRaw) : null;
  const rows: Row[] = [];
  // inputs.seq of each tribunal entry, index-aligned with `rows` (one row per
  // tribunal entry, every branch below pushes exactly once). null = unreadable.
  const inputSeqs: (bigint | null)[] = [];

  for (const e of entries) {
    if (!(str(get(e, "source")) ?? "").startsWith("inquest.tribunal")) continue;
    const seq = intOf(get(e, "seq"));
    const c = get(e, "content");
    inputSeqs.push(intOf(get(get(c ?? null, "inputs") ?? null, "seq")));
    const push = (status: string, detail: string, extra?: string) =>
      rows.push({ seq, status, detail, extra });

    const fp = str(get(get(c!, "decider")!, "sha3_512"));
    if (!isMap(c)) { push(INDETERMINATE, "entry has no content"); continue; }
    if (!fp) { push(INDETERMINATE, "no decider fingerprint"); continue; }
    if (fp !== PINNED_TRIBUNAL) {
      push(REFUSED, "produced by a different decider than SPEC_VERDICT §7 pins");
      continue;
    }
    if (!policy) {
      push(INDETERMINATE, problem !== null
        ? `header policy unreadable (SPEC_VERDICT §4): ${problem}`
        : "no readable policy in the header entry");
      continue;
    }

    const inputs = get(c, "inputs");
    const seqIn = intOf(get(inputs!, "seq"));
    const polDigest = str(get(inputs!, "policy_sha3_512"));
    if (!isMap(inputs) || seqIn === null || !polDigest) {
      push(INDETERMINATE, "inputs missing or incomplete"); continue;
    }
    // §8.1 step 3a: a clock that is PRESENT but not an integer is unreadable,
    // not absent. Reading it as null made C5 false and refuted a genuine verdict
    // sealed with time.time() (red-team 2026-09-26, G3-1b).
    const nowRaw = get(inputs, "now");
    const now = nowRaw === null || nowRaw === undefined ? null : intOf(nowRaw);
    if (nowRaw !== null && nowRaw !== undefined && now === null) {
      push(INDETERMINATE, "inputs.now is neither an integer nor null (SPEC_VERDICT §3)"); continue;
    }
    // §8.1 step 3b: a readable seq that is not a 1-based index cannot be right.
    if (seqIn < 1n) {
      push(REFUTED, `inputs.seq ${seqIn} is not a 1-based index (SPEC_VERDICT §3, §8.1 step 3b)`); continue;
    }
    if (polDigest !== digest(policy.raw)) {
      push(REFUSED, "the header policy is not the one this verdict was minted against");
      continue;
    }
    const declared = [...new Set(policy.destructiveOps)].sort();
    if (declared.join("\n") !== PINNED_DESTRUCTIVE_OPS.join("\n")) {
      push(REFUSED, "the policy declares destructive operations the pinned decider does not have");
      continue;
    }
    const action = get(c, "proposed_action");
    const tool = str(get(action!, "tool")), target = str(get(action!, "target"));
    if (!isMap(action) || !tool || !target) {
      push(INDETERMINATE, "no proposed action to re-derive a verdict about"); continue;
    }
    const grantDigest = str(get(get(c, "grant") ?? null as any, "action_sha3_512"));
    if (grantDigest && grantDigest !== digest(action)) {
      push(REFUTED, "the proposed action does not match the digest its grant was minted against");
      continue;
    }
    // §8.1 step 6b: a grant that claims a validity window must carry the one
    // the policy derives at the sealed clock. Absent, nothing is claimed.
    const grant = get(c, "grant") ?? null;
    if (isMap(grant) && (grant.has("valid_not_before") || grant.has("valid_not_after"))) {
      const lo = intOf(get(grant, "valid_not_before")), hi = intOf(get(grant, "valid_not_after"));
      if (lo === null || hi === null) {
        push(INDETERMINATE, "grant validity window is not a pair of integers (SPEC_VERDICT §3)");
        continue;
      }
      const derived = policy.authorizations.length === 0
        ? null : authorityWindow(policy.authorizations, target, now);
      if (derived === null || derived[0] !== lo || derived[1] !== hi) {
        push(REFUTED, `the grant claims validity over [${lo}, ${hi}] but the policy at the sealed clock justifies `
             + (derived === null ? "no window" : `[${derived[0]}, ${derived[1]}]`));
        continue;
      }
    }

    // §8.1 step 3c: C6 reads the parameter names. A tribunal record always
    // carries `params`, so one that does not cannot say what it asked for.
    const params = get(action, "params");
    if (!isMap(params)) {
      push(INDETERMINATE, "proposed_action.params is not an object (SPEC_VERDICT §3)"); continue;
    }
    const values = clauses(policy, tool, target, seqIn, now, params);
    const proceeds = CLAUSE_IDS.every((k) => values[k]);
    const failing = CLAUSE_IDS.filter((k) => !values[k]);

    let recorded: string | null = null;
    for (const o of arr(get(c, "opinions"))) {
      if (str(get(o, "judge")) === "math") recorded = str(get(o, "decision"));
    }
    if (recorded === null) { push(INDETERMINATE, "no math opinion in the record"); continue; }

    const expected = proceeds ? "PROCEED" : "BLOCK";
    if (recorded !== expected) {
      push(REFUTED, `sealed math seat says ${recorded}, re-derivation gives ${expected}`,
           `clauses: ${failing.join(", ")}`);
      continue;
    }
    if (str(get(c, "decision")) === "PROCEED" && !proceeds) {
      push(REFUTED, "PROCEEDED on an action the policy does not permit", `clauses: ${failing.join(", ")}`);
      continue;
    }
    push(VERIFIED, "re-derivation agrees with the sealed math seat");
  }

  // §8.1.1 — the one property that exists only ACROSS verdicts. inputs.seq is
  // the action's index in the investigation (§3), so two verdicts carrying the
  // same one cannot both be right: re-deriving C4 from each alone let N
  // verdicts sealed with seq=1 pass a budget of 1. Uniqueness only -- NOT chain
  // order (concurrent sealing reorders honestly) and NOT contiguity (a reserved
  // slot can end without a sealed verdict).
  const carriers = new Map<bigint, number>();
  for (const s of inputSeqs) if (s !== null) carriers.set(s, (carriers.get(s) ?? 0) + 1);
  inputSeqs.forEach((s, k) => {
    const n = s === null ? 0 : carriers.get(s) ?? 0;
    if (n > 1) {
      rows[k] = { seq: rows[k]!.seq, status: REFUTED,
                  detail: `seq ${s} is carried by ${n} verdicts (SPEC_VERDICT §8.1.1)` };
    }
  });
  return rows;
}

/**
 * SPEC_VERDICT §8.2, porte A (ratified 2026-09-12) — the `undecidable` set as
 * the RECEIPT states it, or `null` when the receipt does not state it at all.
 *
 * `null`, never `[]` as a stand-in. An empty set meaning "we do not know" is
 * indistinguishable from one meaning "nothing was unevaluable", and that is
 * exactly how a silence becomes a pass.
 *
 * The ONE case where an absent key is still derivable: `PROCEED`. §6.4 makes
 * `PROCEED` unreachable while any rule went unevaluated, so on a PROCEED
 * receipt the set is provably empty. On a `BLOCK` the absence establishes
 * nothing (a violation outranks an undecidable rule, so both can be true at
 * once); on a `REFUSE` it says only that the set is NON-empty, never which.
 *
 * This rule is a deliberate MIRROR of `_sealed_undecidable` in
 * `inquest/govgate.py`. Two implementations of one rule is a bug waiting unless
 * something fails when they diverge -- here that something is
 * `tests/test_differential_ts.py`, and it carries a vector for each of the
 * three answers below. Without those vectors this comment would be a promise,
 * not a guard.
 */
export function sealedUndecidableSet(c: Map<string, Json>, decision: string | null): string[] | null {
  if (!c.has("undecidable")) return decision === "PROCEED" ? [] : null;
  const raw = get(c, "undecidable");
  if (!Array.isArray(raw)) return null;              // malformed, not a verdict
  if (!raw.every((x) => typeof x === "string")) return null;
  return (raw as string[]).slice().sort();
}

/**
 * SPEC_VERDICT §6.4 / §8.2 -- the GovGate decision for one action under one
 * sealed policy: the rules broken, the rules that could not be evaluated, and
 * the decision they imply. ONE derivation, used by the receipt check below and
 * by verify-ledger.ts (the client-path ledger, §6.8): two readers, one rule.
 */
export function deriveGovgate(policyRaw: Json, action: Json):
    { violated: string[]; undecidable: string[]; expected: string } | { refused: string } {
  // §6.4 — THREE decisions, and the two lists are never merged.
  const violated: string[] = [];
  const undecidable: string[] = [];

  // §6.4.1 — obligations the policy DECLARES it does not encode. They enter
  // `undecidable` exactly like a rule that could not be evaluated, because
  // they are the same failure one storey up: a rule that was never written.
  // Mirrored from `Policy.uncovered` in inquest/govgate.py. If this file did
  // not read the key, a receipt sealed REFUSE by the gate would re-derive as
  // PROCEED here and the second implementation would REFUTE a correct
  // verdict -- a false red in our own name, which is the §11 shape.
  const uncoveredRaw = get(policyRaw, "uncovered");
  if (uncoveredRaw !== undefined) {
    if (!Array.isArray(uncoveredRaw)) {
      return { refused: "the sealed policy carries a malformed `uncovered` (§6.4.1)" };
    }
    let bad = false;
    for (const u of uncoveredRaw) {
      const uid = isMap(u) ? str(get(u, "id")) : undefined;
      const ob = isMap(u) ? str(get(u, "obligation")) : undefined;
      const wy = isMap(u) ? str(get(u, "why")) : undefined;
      if (!uid || !ob || !wy) { bad = true; break; }
      undecidable.push(uid);
    }
    if (bad) {
      return { refused: "an `uncovered` entry is missing id/obligation/why (§6.4.1)" };
    }
  }

  for (const con of arr(get(policyRaw, "constraints"))) {
    const id = str(get(con, "id")) ?? "?";
    try {
      if (evalBool(get(con, "predicate")!, action, id)) violated.push(id);
    } catch (err) {
      if (err instanceof Unanchored) undecidable.push(id);   // §6.5.1
      else if (err instanceof Refusal) violated.push(id);    // §6.3, fail-safe
      // Anything else is a bug in THIS file, not a fact about the receipt.
      // Swallowing it as a violation would publish a false red in our own
      // name -- the exact shape of defect §11 was written about.
      else throw err;
    }
  }
  // "REFUSE" is a GovGate DECISION (§6.4) and has nothing to do with the
  // verifier status REFUSED (§8). Two different words one letter apart, in one
  // file -- written out as a literal so the constant is never reached for by
  // mistake. PROCEED is unreachable while any rule went unevaluated, which is
  // the entire reason the third state exists.
  const expected = violated.length ? "BLOCK"
                 : undecidable.length ? "REFUSE"
                 : "PROCEED";
  return { violated, undecidable, expected };
}

function recheckGovgate(entries: Json[]): Row[] {
  const header = entries.find((e) =>
    (str(get(e, "source")) ?? "").startsWith("govgate.header"));
  const policyRaw = header ? get(get(header, "content")!, "policy") : undefined;
  const rows: Row[] = [];

  for (const e of entries) {
    if (!(str(get(e, "source")) ?? "").startsWith("govgate:")) continue;
    const seq = intOf(get(e, "seq"));
    const c = get(e, "content");
    const push = (status: string, detail: string, extra?: string) =>
      rows.push({ seq, status, detail, extra });

    if (!isMap(c)) { push(INDETERMINATE, "entry has no content"); continue; }
    if (!policyRaw || !isMap(policyRaw)) {
      push(INDETERMINATE, "no policy sealed in a header entry"); continue;
    }
    const fp = str(get(get(c, "decider") ?? null as any, "sha3_512"));
    if (!fp) { push(INDETERMINATE, "no compiler fingerprint"); continue; }
    if (fp !== PINNED_GOVGATE) {
      push(REFUSED, "produced by a different predicate compiler than §7 pins"); continue;
    }
    if (str(get(c, "policy_sha3_512")) !== digest(policyRaw)) {
      push(REFUSED, "the header policy is not the one this verdict was minted against");
      continue;
    }
    const action = get(c, "action");
    if (!isMap(action)) { push(INDETERMINATE, "the receipt carries no action"); continue; }

    const derived = deriveGovgate(policyRaw, action);
    if ("refused" in derived) { push(REFUSED, derived.refused); continue; }
    const { violated, undecidable, expected } = derived;
    const eq = (a: string[], b: string[]) =>
      JSON.stringify(a.slice().sort()) === JSON.stringify(b.slice().sort());
    const sealedDecision = str(get(c, "decision"));

    // ORDER. The decision and the `violated` set are checked FIRST, before
    // asking whether the third set can be compared at all. Asking "can I
    // compare everything" first would turn a REFUTATION into "could not
    // judge" -- a verdict that cannot be red, which is the defect §10 is
    // built against. A wrong verdict stays wrong even on a receipt that
    // carries less than the spec now asks for.
    if (sealedDecision !== expected || !eq(strings(get(c, "violated")), violated)) {
      push(REFUTED,
           `sealed verdict says ${sealedDecision}, re-derivation gives ${expected}`,
           `re-derived violated: [${violated.join(", ")}]` +
           `\n            sealed      violated: [${strings(get(c, "violated")).join(", ")}]`);
      continue;
    }

    // §8.2 — the THIRD set. Comparing only `decision` and `violated` would let
    // a receipt claiming three unevaluable rules agree with a re-derivation
    // finding one.
    const sealedUndecidable = sealedUndecidableSet(c, sealedDecision);
    if (sealedUndecidable === null) {
      push(INDETERMINATE,
           `the decision and the violated set agree, but this receipt does not ` +
           `state \`undecidable\` and on a ${sealedDecision} it is not derivable`,
           `re-derived undecidable: [${undecidable.join(", ")}]  ` +
           `sealed: nothing says whether the gate found the same ones`);
      continue;
    }
    if (!eq(sealedUndecidable, undecidable)) {
      push(REFUTED,
           `sealed verdict agrees on ${expected} but not on WHICH rules went ` +
           `unevaluated (§8.2)`,
           `re-derived undecidable: [${undecidable.join(", ")}]` +
           `\n            sealed      undecidable: [${sealedUndecidable.join(", ")}]`);
      continue;
    }
    push(VERIFIED, "re-derivation agrees with the sealed verdict");
  }
  return rows;
}

export function recheckDossier(text: string): {
  status: string; rows: Row[]; hasTribunal: boolean;
} {
  const dossier = JsonReader.parse(text);
  const entries = arr(get(dossier, "entries"));
  const tribunal = recheckTribunal(entries);
  const rows = [...tribunal, ...recheckGovgate(entries)];
  const status = rows.length === 0
    ? INDETERMINATE
    : WORST.find((s) => rows.some((r) => r.status === s)) ?? VERIFIED;
  // The "math seat only" caveat is TRIBUNAL-specific. A GovGate receipt is
  // re-derived in full, and printing the narrower claim over it would understate
  // what was checked -- the mirror image of the overclaim this work exists to
  // remove, and just as wrong.
  return { status, rows, hasTribunal: tribunal.length > 0 };
}

export function main(argv: string[]): number {
  const path = argv[2];
  if (!path) {
    process.stderr.write("usage: node verify-verdict.ts <dossier.json>\n");
    return 2;
  }
  let report;
  try {
    report = recheckDossier(readFileSync(path, "utf8"));
  } catch (err) {
    process.stderr.write(`CANNOT VERIFY  ${path}: ${(err as Error).message}\n`);
    return 2;
  }
  for (const r of report.rows) {
    if (r.status === VERIFIED) continue;
    process.stdout.write(`  seq=${r.seq}  ${r.status}  ${r.detail}\n`);
    if (r.extra) process.stdout.write(`            ${r.extra}\n`);
  }
  const n = report.rows.length;
  process.stdout.write(
    `${report.status}  ${n} verdict(s) re-derived from their own sealed inputs\n`);
  if (report.status === VERIFIED && n > 0 && report.hasTribunal) {
    process.stdout.write(
      "  scope: for tribunal verdicts, the math seat only. The intent and " +
      "behavior seats are not functions of the record and are NOT covered " +
      "(SPEC_VERDICT §10).\n");
  }
  return EXIT[report.status] ?? 3;
}

// Compare REAL paths. argv[1] keeps a symlink as typed (/tmp and /var are
// symlinks on macOS), import.meta.filename does not. The plain === made this
// verifier exit 0 WITHOUT VERIFYING ANYTHING when called by an absolute path
// through a symlink -- a skip that reads as a pass (found 2026-09-24).
function invokedDirectly(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(import.meta.filename);
  } catch (err) {
    // argv[1] names no readable file: not a direct run of this module.
    process.stderr.write(`cannot resolve ${process.argv[1]}: ${String(err)}\n`);
    return false;
  }
}
if (invokedDirectly()) process.exit(main(process.argv));
