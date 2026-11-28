/**
 * Sceal dossier verifier — independent implementation of SPEC_CANON.md.
 *
 * Zero dependencies. Zero build step. Node's own crypto provides all three
 * primitives (SHA3-512, Ed25519, ML-DSA-65), so there is nothing to install
 * beyond Node itself and nothing to trust beyond OpenSSL.
 *
 * This exists so that "verifiable by a third party" is a fact rather than a
 * claim: it shares no code with the Python implementation that produces
 * dossiers, and it was written from the specification.
 *
 *   node verify.ts dossier.json --expect-key KEY.json
 *
 * Exit codes:  0 = VERIFIED (chain intact AND signed by the expected key)   1 = FAILED (incl. KEY MISMATCH)
 *              2 = cannot verify / usage / key file beside the dossier   4 = INTACT, key not checked
 *
 * 2026-11-25 (Dom's review): without a key this answered VERIFIED, exit 0, and a dossier re-signed with a
 * forger's own key passed (lab/px4_rtl_case/results/review_tests/FORGED_gate_dossier_new_key.json). The key the
 * dossier carries is the forger's own; only a key given from elsewhere (--expect-key, never beside the dossier)
 * says whose it is. Same contract and exit codes as `inquest.cli verify` and `sceal verify`.
 *
 * "Cannot verify" is a THIRD state and never collapses into either of the
 * others. A verifier that cannot check the post-quantum signature and prints
 * VERIFIED anyway has silently discarded the guarantee the dossier exists to
 * carry -- so it says so and exits 2 instead.
 */

import { createHash, createPublicKey, verify as cryptoVerify, generateKeyPairSync } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { attestationCount, keyStatus, parseKeyLog, rootFingerprint, verifyKeyLog } from "./keylog.ts";

const GENESIS_PREV = "0".repeat(128);

// ---------------------------------------------------------------------------
// SPEC §2.1 — numbers.
//
// The spec is explicit that integers and floats encode differently (`1` vs
// `1.0`) and that exponents are Python-shaped (`1e-07`, not `1e-7`).
// JavaScript has ONE numeric type, so a parsed `1.0` is indistinguishable from
// `1` and re-encoding would silently produce the wrong bytes. The spec
// anticipates exactly this and directs a verifier to "preserve the lexical
// form of the source instead" -- which is why this file ships its own JSON
// reader rather than using JSON.parse.
// ---------------------------------------------------------------------------

/**
 * A number kept as it was written in the file, never re-formatted.
 *
 * Written as an explicit field rather than a constructor parameter property:
 * Node runs TypeScript by STRIPPING types, and a parameter property would
 * require code generation. Keeping to strip-only syntax is what lets this file
 * run with `node verify.ts` and no build step at all.
 */
class RawNumber {
  readonly lexeme: string;
  constructor(lexeme: string) { this.lexeme = lexeme; }
}

type Json = null | boolean | string | RawNumber | Json[] | Map<string, Json>;

/**
 * SPEC_CANON §2 C5 (1.1): a document that repeats a member name inside one
 * object is not a Sceal document. Its own class so `main` can report FAILED
 * (the document was read and is invalid) rather than CANNOT VERIFY. Compared
 * on the DECODED key, so `"a"` and `"\u0061"` are the same name.
 */
class DuplicateKey extends Error {}

class JsonReader {
  private i = 0;
  private readonly src: string;
  constructor(src: string) { this.src = src; }

  static parse(text: string): Json {
    const r = new JsonReader(text);
    r.ws();
    const v = r.value();
    r.ws();
    if (r.i !== r.src.length) throw new Error(`trailing content at offset ${r.i}`);
    return v;
  }

  private ws(): void {
    while (this.i < this.src.length && " \t\n\r".includes(this.src[this.i]!)) this.i++;
  }

  private lit(word: string): void {
    if (this.src.startsWith(word, this.i)) this.i += word.length;
    else throw new Error(`expected ${word} at offset ${this.i}`);
  }

  private value(): Json {
    const c = this.src[this.i];
    if (c === undefined) throw new Error("unexpected end of input");
    if (c === "{") return this.object();
    if (c === "[") return this.array();
    if (c === '"') return this.string();
    if (c === "t") { this.lit("true"); return true; }
    if (c === "f") { this.lit("false"); return false; }
    if (c === "n") { this.lit("null"); return null; }
    // §2.1: NaN and Infinity are not RFC 8259 JSON and are refused, not parsed.
    if (c === "N" || c === "I" || (c === "-" && this.src[this.i + 1] === "I")) {
      throw new Error(`NaN/Infinity are not valid JSON (offset ${this.i})`);
    }
    return this.number();
  }

  private object(): Map<string, Json> {
    this.i++; // {
    const out = new Map<string, Json>();
    this.ws();
    if (this.src[this.i] === "}") { this.i++; return out; }
    for (;;) {
      this.ws();
      if (this.src[this.i] !== '"') throw new Error(`expected key at offset ${this.i}`);
      const k = this.string();
      this.ws();
      if (this.src[this.i] !== ":") throw new Error(`expected ':' at offset ${this.i}`);
      this.i++;
      this.ws();
      // C5: never last-wins. A repeated name gives the document two readings
      // (parsers disagree on which occurrence counts) while the seal, computed
      // over the re-encoded value, verifies under one of them.
      if (out.has(k)) throw new DuplicateKey(`duplicate key ${JSON.stringify(k)} at offset ${this.i}`);
      out.set(k, this.value());
      this.ws();
      const c = this.src[this.i];
      if (c === ",") { this.i++; continue; }
      if (c === "}") { this.i++; return out; }
      throw new Error(`expected ',' or '}' at offset ${this.i}`);
    }
  }

  private array(): Json[] {
    this.i++; // [
    const out: Json[] = [];
    this.ws();
    if (this.src[this.i] === "]") { this.i++; return out; }
    for (;;) {
      this.ws();
      out.push(this.value());
      this.ws();
      const c = this.src[this.i];
      if (c === ",") { this.i++; continue; }
      if (c === "]") { this.i++; return out; }
      throw new Error(`expected ',' or ']' at offset ${this.i}`);
    }
  }

  private string(): string {
    this.i++; // opening quote
    let out = "";
    for (;;) {
      const c = this.src[this.i];
      if (c === undefined) throw new Error("unterminated string");
      if (c === '"') { this.i++; return out; }
      if (c !== "\\") { out += c; this.i++; continue; }
      const esc = this.src[this.i + 1];
      this.i += 2;
      switch (esc) {
        case '"': out += '"'; break;
        case "\\": out += "\\"; break;
        case "/": out += "/"; break;
        case "b": out += "\b"; break;
        case "f": out += "\f"; break;
        case "n": out += "\n"; break;
        case "r": out += "\r"; break;
        case "t": out += "\t"; break;
        case "u": {
          const hex = this.src.slice(this.i, this.i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new Error(`bad \\u escape at ${this.i}`);
          // Surrogates are kept as-is; JS strings are UTF-16, so a pair
          // reassembles naturally and re-escapes to the same two units (§C3).
          out += String.fromCharCode(parseInt(hex, 16));
          this.i += 4;
          break;
        }
        default: throw new Error(`bad escape \\${esc} at offset ${this.i - 2}`);
      }
    }
  }

  private number(): RawNumber {
    const start = this.i;
    if (this.src[this.i] === "-") this.i++;
    while (this.i < this.src.length && this.src[this.i]! >= "0" && this.src[this.i]! <= "9") this.i++;
    if (this.src[this.i] === ".") {
      this.i++;
      while (this.i < this.src.length && this.src[this.i]! >= "0" && this.src[this.i]! <= "9") this.i++;
    }
    const e = this.src[this.i];
    if (e === "e" || e === "E") {
      this.i++;
      if (this.src[this.i] === "+" || this.src[this.i] === "-") this.i++;
      while (this.i < this.src.length && this.src[this.i]! >= "0" && this.src[this.i]! <= "9") this.i++;
    }
    const lexeme = this.src.slice(start, this.i);
    if (lexeme === "" || lexeme === "-") throw new Error(`bad number at offset ${start}`);
    return new RawNumber(lexeme);
  }
}

// ---------------------------------------------------------------------------
// SPEC §2 — canonical encoding.
// ---------------------------------------------------------------------------

const SHORT_ESCAPES: ReadonlyMap<string, string> = new Map([
  ['"', '\\"'], ["\\", "\\\\"], ["\n", "\\n"], ["\r", "\\r"],
  ["\t", "\\t"], ["\b", "\\b"], ["\f", "\\f"],
]);

/** §C3: printable ASCII verbatim, everything else as lowercase \uXXXX. */
function encodeString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {   // by UTF-16 code UNIT: astral chars
    const ch = s[i]!;                     // emit as their two surrogates (§C3)
    const short = SHORT_ESCAPES.get(ch);
    if (short !== undefined) { out += short; continue; }
    const code = ch.charCodeAt(0);
    out += code >= 0x20 && code <= 0x7e ? ch : "\\u" + code.toString(16).padStart(4, "0");
  }
  return out + '"';
}

/**
 * §C1: sort by ascending Unicode CODE POINT.
 *
 * JavaScript's default string comparison orders by UTF-16 code unit, which
 * disagrees with code-point order for astral characters -- the exact
 * divergence §2.2 warns about (a leading surrogate D83D sorts below FFFD as a
 * code unit, above it as a code point). Using `<` here would be a silent bug
 * that only ever shows up on emoji keys.
 */
function compareByCodePoint(a: string, b: string): number {
  const ca = Array.from(a), cb = Array.from(b);
  const n = Math.min(ca.length, cb.length);
  for (let i = 0; i < n; i++) {
    const x = ca[i]!.codePointAt(0)!, y = cb[i]!.codePointAt(0)!;
    if (x !== y) return x - y;
  }
  return ca.length - cb.length;
}

function canonicalText(v: Json): string {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "string") return encodeString(v);
  if (v instanceof RawNumber) return v.lexeme;          // §2.1: never re-format
  if (Array.isArray(v)) return "[" + v.map(canonicalText).join(",") + "]";
  if (v instanceof Map) {
    const keys = Array.from(v.keys()).sort(compareByCodePoint);
    return "{" + keys.map((k) => encodeString(k) + ":" + canonicalText(v.get(k)!)).join(",") + "}";
  }
  throw new Error("not JSON-compatible");
}

/** §3: H(v) = SHA3-512(canonical(v)), lowercase hex. */
function H(v: Json): string {
  return createHash("sha3-512").update(Buffer.from(canonicalText(v), "utf8")).digest("hex");
}

// ---------------------------------------------------------------------------
// SPEC §4, §5, §7 — signatures.
//
// Both public keys travel as raw hex, so they are wrapped in the SPKI DER
// envelope Node expects. The ML-DSA-65 OID is 2.16.840.1.101.3.4.3.18
// (FIPS 204); the prefix below was read back from a Node-generated key rather
// than hand-derived, so it cannot be wrong about the encoding Node accepts.
// ---------------------------------------------------------------------------

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const MLDSA65_SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");

const ED25519_PUBKEY_BYTES = 32;
const MLDSA65_PUBKEY_BYTES = 1952;   // §7: FIPS 204 parameter sizes
const MLDSA65_SIG_BYTES = 3309;

function hexToBuf(hex: string, what: string): Buffer {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) throw new Error(`${what}: not hex`);
  return Buffer.from(hex, "hex");
}

/** §4 dual signature check, exported for keylog.ts. null = both valid. */
export function verifyDualSig(digestHex: string, sigEdHex: string, sigPqHex: string,
                              edPubHex: string, pqPubHex: string): string | null {
  return verifyDual(digestHex, sigEdHex, sigPqHex, edPubHex, pqPubHex);
}

function verifyDual(digestHex: string, sigEdHex: string, sigPqHex: string,
                    edPubHex: string, pqPubHex: string): string | null {
  // §4: the signed message is the ASCII of the 128 hex characters.
  const message = Buffer.from(digestHex, "ascii");
  try {
    const edPub = hexToBuf(edPubHex, "ed25519 public key");
    if (edPub.length !== ED25519_PUBKEY_BYTES) return `ed25519 public key is ${edPub.length} bytes, expected ${ED25519_PUBKEY_BYTES}`;
    const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, edPub]), format: "der", type: "spki" });
    if (!cryptoVerify(null, message, key, hexToBuf(sigEdHex, "ed25519 signature"))) return "ed25519 signature invalid";
  } catch (err) {
    return `ed25519 signature invalid (${(err as Error).message})`;
  }
  try {
    const pqPub = hexToBuf(pqPubHex, "ml-dsa public key");
    if (pqPub.length !== MLDSA65_PUBKEY_BYTES) return `ml-dsa public key is ${pqPub.length} bytes, expected ${MLDSA65_PUBKEY_BYTES}`;
    const sig = hexToBuf(sigPqHex, "ml-dsa signature");
    if (sig.length !== MLDSA65_SIG_BYTES) return `ml-dsa signature is ${sig.length} bytes, expected ${MLDSA65_SIG_BYTES}`;
    const key = createPublicKey({ key: Buffer.concat([MLDSA65_SPKI_PREFIX, pqPub]), format: "der", type: "spki" });
    if (!cryptoVerify(null, message, key, sig)) return "ml-dsa signature invalid";
  } catch (err) {
    return `ml-dsa signature invalid (${(err as Error).message})`;
  }
  return null;
}

// ---------------------------------------------------------------------------
// SPEC §7 — verification algorithm.
// ---------------------------------------------------------------------------

function str(m: Map<string, Json>, k: string): string {
  const v = m.get(k);
  return typeof v === "string" ? v : "";
}

function intOf(m: Map<string, Json>, k: string): number | null {
  const v = m.get(k);
  return v instanceof RawNumber ? Number(v.lexeme) : null;
}

function asMap(v: Json | undefined): Map<string, Json> | null {
  return v instanceof Map ? v : null;
}

export function verifyDossier(dossier: Map<string, Json>): string[] {
  const failures: string[] = [];
  const pk = asMap(dossier.get("public_keys"));
  if (pk === null) return ["dossier carries no public_keys"];
  const edPub = str(pk, "ed25519");
  const pqPub = str(pk, "mldsa65");
  if (!edPub || !pqPub) return ["dossier is missing one of the two public keys"];

  const entries = dossier.get("entries");
  if (!Array.isArray(entries)) return ["dossier carries no entries array"];

  // Every real chain head, so an anchor cannot claim to cover a chain it does
  // not belong to (§7 step 3). The web verifier has had this check since
  // 2026-09-11 and this file had not: a dossier whose anchored head had been
  // cut off the chain -- no key needed -- was VERIFIED here and FAILED there
  // (red-team 2026-09-26, T1). Same message as the web verifier and Python.
  const entryHashes = new Set<string>([GENESIS_PREV]);
  let expectedPrev = GENESIS_PREV;
  entries.forEach((raw, idx) => {
    const e = asMap(raw);
    if (e === null) { failures.push(`entry ${idx}: not an object`); return; }
    const tag = `seq=${intOf(e, "seq") ?? "?"}`;

    if (intOf(e, "seq") !== idx) failures.push(`${tag}: out-of-order (expected seq=${idx})`);
    if (!e.has("content")) failures.push(`${tag}: no content`);
    else if (H(e.get("content")!) !== str(e, "content_hash")) failures.push(`${tag}: content tampered (content_hash mismatch)`);
    if (str(e, "prev_hash") !== expectedPrev) failures.push(`${tag}: broken link (prev_hash mismatch)`);

    // §4: exactly these seven fields, in the preimage.
    const preimage = new Map<string, Json>([
      ["seq", e.get("seq") ?? null],
      ["id", e.get("id") ?? null],
      ["source", e.get("source") ?? null],
      ["target", e.get("target") ?? null],
      ["collected_at", e.get("collected_at") ?? null],
      ["content_hash", e.get("content_hash") ?? null],
      ["prev_hash", e.get("prev_hash") ?? null],
    ]);
    if (H(preimage) !== str(e, "entry_hash")) failures.push(`${tag}: entry_hash mismatch`);

    const sigErr = verifyDual(str(e, "entry_hash"), str(e, "sig_ed25519"), str(e, "sig_mldsa65"), edPub, pqPub);
    if (sigErr !== null) failures.push(`${tag}: ${sigErr}`);

    expectedPrev = str(e, "entry_hash");
    entryHashes.add(str(e, "entry_hash"));
  });

  // §5: anchors — same walk, plus witnesses_hash.
  const anchors = dossier.get("anchors");
  if (Array.isArray(anchors)) {
    let expectedPrevAnchor = GENESIS_PREV;
    anchors.forEach((raw, idx) => {
      const a = asMap(raw);
      if (a === null) { failures.push(`anchor ${idx}: not an object`); return; }
      const tag = `anchor seq=${intOf(a, "seq") ?? "?"}`;

      if (intOf(a, "seq") !== idx) failures.push(`${tag}: out-of-order (expected seq=${idx})`);
      const witnesses = a.get("witnesses") ?? [];
      if (H(witnesses) !== str(a, "witnesses_hash")) failures.push(`${tag}: witnesses tampered (witnesses_hash mismatch)`);
      if (str(a, "prev_anchor_hash") !== expectedPrevAnchor) failures.push(`${tag}: broken anchor link`);
      if (!entryHashes.has(str(a, "digest"))) failures.push(`${tag}: digest does not match any chain head`);

      const preimage = new Map<string, Json>([
        ["seq", a.get("seq") ?? null],
        ["digest", a.get("digest") ?? null],
        ["anchored_at", a.get("anchored_at") ?? null],
        ["prev_anchor_hash", a.get("prev_anchor_hash") ?? null],
        ["witnesses_hash", a.get("witnesses_hash") ?? null],
      ]);
      if (H(preimage) !== str(a, "anchor_hash")) failures.push(`${tag}: anchor_hash mismatch`);

      const sigErr = verifyDual(str(a, "anchor_hash"), str(a, "sig_ed25519"), str(a, "sig_mldsa65"), edPub, pqPub);
      if (sigErr !== null) failures.push(`${tag}: ${sigErr}`);

      expectedPrevAnchor = str(a, "anchor_hash");
    });
  }

  return failures;
}

export function parseDossier(text: string): Map<string, Json> {
  const v = JsonReader.parse(text);
  if (!(v instanceof Map)) throw new Error("dossier root is not a JSON object");
  return v;
}

export { H as hashCanonical, canonicalText, compareByCodePoint, RawNumber, JsonReader, DuplicateKey };
export type { Json };

// ---------------------------------------------------------------------------
// Capability gate + CLI.
// ---------------------------------------------------------------------------

/** Refuse to run at all if a primitive is missing, rather than skip it quietly. */
function missingPrimitive(): string | null {
  try {
    createHash("sha3-512");
  } catch { return "SHA3-512 unavailable in this Node build"; }
  try {
    generateKeyPairSync("ed25519");
  } catch { return "Ed25519 unavailable in this Node build"; }
  try {
    // ML-DSA-65 needs OpenSSL 3.5+ (Node 24+). Without it a verifier can only
    // check the classical half -- which is precisely the dual-signature
    // guarantee being thrown away, so we stop instead of reporting VERIFIED.
    generateKeyPairSync("ml-dsa-65" as never);
  } catch {
    return "ML-DSA-65 unavailable in this Node build (needs Node 24+ / OpenSSL 3.5+).\n" +
           "  Refusing to report a verdict: checking only Ed25519 would silently\n" +
           "  discard the post-quantum guarantee this dossier exists to carry.";
  }
  return null;
}

/**
 * SPEC_CANON.md §5.1 — report WHICH SIDE of the time interval the dossier pins.
 *
 * Written against the specification, not against the Python. That is the point
 * of a second implementation: if §5.1 is ambiguous, these two disagree and the
 * spec is what gets fixed.
 *
 * Three states, never two. An absent `bound` counts toward neither direction,
 * and `type` is never used to guess one — an unknown witness is a reason to
 * abstain. A witness whose `status` is not "ok" is still a recorded fact and
 * must not be reported as silence.
 */
export function temporalBounds(anchors: Json): string {
  if (!Array.isArray(anchors)) return "";
  let before = 0, after = 0, unspecified = 0, down = 0, unreplayed = 0;

  for (const rawAnchor of anchors) {
    const a = asMap(rawAnchor);
    if (a === null) continue;
    const witnesses = a.get("witnesses");
    if (!Array.isArray(witnesses)) continue;
    for (const rawWitness of witnesses) {
      const w = asMap(rawWitness);
      if (w === null) continue;
      if (str(w, "status") !== "ok") { down++; continue; }
      // §11.1: an OpenTimestamps receipt proves nothing until it replays to a
      // Bitcoin attestation, and this verifier does not replay it. Abstain,
      // out loud -- never count a calendar promise as an upper bound.
      if (str(w, "type") === "opentimestamps") { unreplayed++; continue; }
      const bound = str(w, "bound");
      if (bound === "before") before++;
      else if (bound === "after") after++;
      else unspecified++;
    }
  }

  if (before === 0 && after === 0 && unspecified === 0 && unreplayed === 0) {
    return down > 0
      ? `time       UNBOUNDED — ${down} witness(es) recorded as unavailable at seal time; anchored_at is self-declared.\n`
      : "";
  }

  let tail = unspecified > 0
    ? `  (${unspecified} witness(es) predate the direction field — counted in neither)` : "";
  if (down > 0) tail += `  (${down} unavailable at seal time)`;
  if (unreplayed > 0) tail += `  (${unreplayed} OpenTimestamps proof(s) not replayed here — counted in neither; \`sceal verify\` replays them)`;

  if (before > 0 && after > 0) {
    return `time       BOUNDED both sides — ${after} lower, ${before} upper. Backdating requires rewriting a public record.${tail}\n`;
  }
  if (before > 0) {
    return `time       upper bound only (${before}) — proves it existed by then; does NOT exclude backdating.${tail}\n`;
  }
  if (after > 0) {
    return `time       lower bound only (${after}) — proves it is not backdated; no deadline established.${tail}\n`;
  }
  if (unspecified > 0) {
    return `time       direction unrecorded — ${unspecified} witness(es) predate the bound field; treat as unbounded.\n`;
  }
  return `time       UNBOUNDED — nothing this verifier can check bounds the time.${tail}\n`;
}

export const KEY_NOT_CHECKED = 4;

/** --expect-key FILE: {"ed25519": hex, "mldsa65" | "mldsa": hex}, optionally under "public_keys". */
export function readExpectedKey(path: string): { ed25519: string; mldsa65: string } | string {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, "utf8"));
  } catch (err) {
    return `expected key unreadable: ${(err as Error).message}`;
  }
  if (raw === null || typeof raw !== "object") return "expected key file must be a JSON object";
  const top = raw as Record<string, unknown>;
  const k = (top["public_keys"] !== null && typeof top["public_keys"] === "object"
    ? top["public_keys"] : top) as Record<string, unknown>;
  const ed = typeof k["ed25519"] === "string" ? k["ed25519"].toLowerCase() : "";
  const mlv = typeof k["mldsa65"] === "string" ? k["mldsa65"] : k["mldsa"];
  const ml = typeof mlv === "string" ? mlv.toLowerCase() : "";
  if (!ed || !ml) return "expected key file must give both ed25519 and mldsa65";
  return { ed25519: ed, mldsa65: ml };
}

// The Ironproof root this verifier is pinned to: sceal/IRONPROOF_ROOT_FINGERPRINT, the value published in DNS at
// _sceal.ironproof.ai and _sceal.capital-b.ca. --expect-root pins another root. Absent pin file: refused, never 0.
const ROOT_PIN_FILE = resolve(dirname(fileURLToPath(import.meta.url)), "..", "IRONPROOF_ROOT_FINGERPRINT");

function takeOpt(args: string[], name: string): string | undefined | null {
  const i = args.indexOf(name);
  if (i < 0) return undefined;
  const v = args[i + 1];
  args.splice(i, 2);
  return v === undefined ? null : v;
}

function main(argv: readonly string[]): number {
  const args = argv.slice(2);
  const keylogPath = takeOpt(args, "--keylog");
  const expectRoot = takeOpt(args, "--expect-root");
  if (keylogPath === null || expectRoot === null) {
    process.stderr.write("--keylog and --expect-root each need a value\n");
    return 2;
  }
  let keyPath: string | undefined;
  const ki = args.indexOf("--expect-key");
  if (ki >= 0) {
    keyPath = args[ki + 1];
    if (keyPath === undefined) {
      process.stderr.write("--expect-key needs a file\n");
      return 2;
    }
    args.splice(ki, 2);
  }
  const path = args[0];
  if (path === undefined || path === "-h" || path === "--help") {
    process.stdout.write("usage: node verify.ts <dossier.json> [--keylog LOG.json [--expect-root FP] | --expect-key KEY.json]\n");
    return 2;
  }
  if (keylogPath !== undefined && keyPath !== undefined) {
    process.stderr.write("give --keylog or --expect-key, not both\n");
    return 2;
  }
  let expected: { ed25519: string; mldsa65: string } | null = null;
  if (keyPath !== undefined) {
    if (dirname(resolve(keyPath)) === dirname(resolve(path))) {
      process.stderr.write("REFUSED  the expected key file sits beside the dossier: a key shipped with the document "
        + "proves nothing about who signed it.\n");
      return 2;
    }
    const k = readExpectedKey(keyPath);
    if (typeof k === "string") {
      process.stderr.write(`CANNOT VERIFY  ${k}\n`);
      return 2;
    }
    expected = k;
  }

  const missing = missingPrimitive();
  if (missing !== null) {
    process.stderr.write(`CANNOT VERIFY  ${missing}\n`);
    return 2;
  }

  let dossier: Map<string, Json>;
  try {
    dossier = parseDossier(readFileSync(path, "utf8"));
  } catch (err) {
    // §7 step 0: a repeated member name is FAILED, not "cannot verify" --
    // the file was read, and what it holds is not a Sceal document.
    if (err instanceof DuplicateKey) {
      process.stderr.write(`FAILED  ${path}: ${err.message} (SPEC_CANON §2 C5)\n`);
      return 1;
    }
    process.stderr.write(`CANNOT VERIFY  ${path}: ${(err as Error).message}\n`);
    return 2;
  }

  const failures = verifyDossier(dossier);
  const entries = dossier.get("entries");
  const anchors = dossier.get("anchors");
  const nEntries = Array.isArray(entries) ? entries.length : 0;
  const nAnchors = Array.isArray(anchors) ? anchors.length : 0;

  if (failures.length === 0 && keylogPath !== undefined) {
    return withKeyLog(dossier, keylogPath, expectRoot, nEntries, nAnchors, anchors);
  }
  if (failures.length === 0) {
    const anchorNote = nAnchors > 0 ? ` + ${nAnchors} temporal anchor(s)` : "";
    // The key is decided BEFORE the first word is printed (the Python verifier printed VERIFIED first, fixed 2b1097c).
    const pk = asMap(dossier.get("public_keys"));
    const keyMatches = expected !== null && pk !== null
      && str(pk, "ed25519").toLowerCase() === expected.ed25519 && str(pk, "mldsa65").toLowerCase() === expected.mldsa65;
    if (expected !== null && !keyMatches) {
      process.stderr.write(`FAILED  KEY MISMATCH — the chain is intact but signed by a key other than the expected one `
        + `(${keyPath}): exactly what a re-signed forgery looks like.\n`);
      return 1;
    }
    const word = keyMatches ? "VERIFIED" : "INTACT  ";
    process.stdout.write(`${word}  ${nEntries} entries${anchorNote}  (Ed25519 + ML-DSA-65 + SHA3-512 chain intact)\n`);
    const tc = asMap(dossier.get("toolchain"));
    process.stdout.write(tc !== null
      ? `sealed by  liboqs ${str(tc, "liboqs") || "unknown"} / python ${str(tc, "liboqs_python") || "unknown"}, ${str(tc, "canonical_form") || "canonical form unrecorded"}\n`
      : "sealed by  not recorded (dossier predates schema 1.2)\n");
    process.stdout.write(temporalBounds(anchors));
    // SPEC_CANON.md §10: a verifier given no key log MUST say the key was not
    // checked. This implementation does not read key logs at all, so it says so
    // every time — that is a true statement about this verifier, not a stub.
    // Staying silent would let "the chain is intact" be read as "the keys are
    // theirs", which is the single inference a dossier cannot support alone.
    process.stdout.write(keyMatches
      ? `key        MATCHES the expected key (${keyPath}). This verifier does not read key logs (§10).\n`
      : "key        NOT CHECKED — no --expect-key given. Chain integrity says nothing about whose keys these are. "
        + `Exit code ${KEY_NOT_CHECKED}: not authenticated.\n`);
    process.stdout.write("checked by an independent implementation of SPEC_CANON.md — no Sceal code involved\n");
    return keyMatches ? 0 : KEY_NOT_CHECKED;
  }

  process.stderr.write(`FAILED  ${nEntries} entries / ${nAnchors} anchors checked, ${failures.length} problem(s):\n`);
  for (const f of failures) process.stderr.write(`  - ${f}\n`);
  return 1;
}

/**
 * --keylog (2026-11-25, A2). Decided before the first word is printed:
 *   log invalid, root not the pinned one, key unknown          -> FAILED, exit 1
 *   key registered and never retired                            -> VERIFIED, exit 0
 *   key retired                                                 -> INTACT, exit 4: whether the seal predates the
 *     retirement needs the RFC 3161 tokens this verifier does not re-check (`sceal verify --keylog` does)
 */
function withKeyLog(dossier: Map<string, Json>, logPath: string, expectRoot: string | undefined,
                    nEntries: number, nAnchors: number, anchors: Json | undefined): number {
  let log: Map<string, Json>;
  try {
    log = parseKeyLog(readFileSync(logPath, "utf8"));
  } catch (err) {
    process.stderr.write(`FAILED  key log unreadable (${(err as Error).message})\n`);
    return 1;
  }
  let pin = expectRoot?.trim().toLowerCase() ?? "";
  if (pin === "") {
    try {
      pin = readFileSync(ROOT_PIN_FILE, "utf8").trim().toLowerCase();
    } catch {
      process.stderr.write(`FAILED  ROOT NOT PINNED — no ${ROOT_PIN_FILE} and no --expect-root\n`);
      return 1;
    }
  }
  const fp = rootFingerprint(log);
  if (fp !== pin) {
    process.stderr.write(`FAILED  ROOT MISMATCH — this key log's root ${fp.slice(0, 16)}... is not the pinned root `
      + `${pin.slice(0, 16)}...: a log anyone can write enrols anyone's key\n`);
    return 1;
  }
  const logFailures = verifyKeyLog(log);
  if (logFailures.length > 0) {
    process.stderr.write(`FAILED  the key log itself does not verify, ${logFailures.length} problem(s):\n`);
    for (const f of logFailures) process.stderr.write(`  - ${f}\n`);
    return 1;
  }
  const pk = asMap(dossier.get("public_keys"));
  const st = pk === null ? { state: "unknown" as const, registeredAt: "", retiredAt: "" }
    : keyStatus(log, str(pk, "ed25519"), str(pk, "mldsa65"), str(pk, "mldsa_alg") || "ML-DSA-65");
  if (st.state === "unknown") {
    process.stderr.write("FAILED  NOT AUTHORIZED — the chain is intact but the signing key is not in this key log: "
      + "exactly what a re-signed forgery looks like.\n");
    return 1;
  }
  const anchorNote = nAnchors > 0 ? ` + ${nAnchors} temporal anchor(s)` : "";
  const word = st.state === "registered" ? "VERIFIED" : "INTACT  ";
  process.stdout.write(`${word}  ${nEntries} entries${anchorNote}  (Ed25519 + ML-DSA-65 + SHA3-512 chain intact)\n`);
  process.stdout.write(temporalBounds(anchors));
  process.stdout.write(`root       PINNED ${pin.slice(0, 16)}... — the key log verifies (every entry root-signed, `
    + `${attestationCount(log)} attestation(s) recorded, not re-queried)\n`);
  if (st.state === "registered") {
    process.stdout.write(`key        REGISTERED by that root (${st.registeredAt}), never retired.\n`);
    process.stdout.write("checked by an independent implementation of SPEC_CANON.md — no Sceal code involved\n");
    return 0;
  }
  process.stdout.write(`key        RETIRED (registered ${st.registeredAt}, retired ${st.retiredAt}). Whether the seal `
    + "predates the retirement needs the RFC 3161 tokens this verifier does not re-check: run "
    + `\`sceal verify --keylog\`. Exit code ${KEY_NOT_CHECKED}.\n`);
  return KEY_NOT_CHECKED;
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
