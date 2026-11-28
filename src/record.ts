// The on-chain anchor for ONE sealed Ironproof decision.
//
// Why this shape: a Concordium "register data" transaction carries at most 256 bytes
// (MAX_REGISTERED_DATA_SIZE). We do not put the decision itself on chain -- only what
// lets a stranger tie a chain transaction to one entry of a sealed dossier:
//   h  the entry_hash (SHA3-512) of the sealed dossier entry that holds the verdict
//   p  the SHA3-512 digest of the policy the verdict was judged against
//   d  the decision, so a reader of the chain sees allow/block without the dossier
//   a  the agent's token id in the Concordium Agent Registry (CIS-8004)
//   r  the registry contract address [index, subindex]
//   k  a kind tag, v a format version
//
// Encoding: deterministic CBOR (RFC 8949 §4.2.1). The decoder is strict and accepts
// ONLY bytes that it would itself produce: a record with the same meaning but a
// different byte layout is rejected, because two encodings of one record would let
// the same decision hide behind two chain hashes.

export const RECORD_KIND = "ironproof/decision";
export const RECORD_VERSION = 1;
export const MAX_REGISTERED_DATA_SIZE = 256;

export type Decision = "PROCEED" | "BLOCK" | "REFUSE";

const DECISION_CODE: Record<Decision, number> = { BLOCK: 0, PROCEED: 1, REFUSE: 2 };
const CODE_DECISION: ReadonlyMap<number, Decision> = new Map(
  (Object.entries(DECISION_CODE) as Array<[Decision, number]>).map(([k, v]) => [v, k]),
);

export interface AnchorRecord {
  readonly entryHashHex: string; // 128 hex chars
  readonly policyHashHex: string; // 128 hex chars
  readonly decision: Decision;
  readonly agentTokenId: bigint; // u64
  readonly registry: readonly [bigint, bigint]; // [index, subindex]
}

const HEX_512 = /^[0-9a-f]{128}$/;
const U64_MAX = (1n << 64n) - 1n;

export class RecordError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RecordError";
  }
}

function assertU64(name: string, n: bigint): void {
  if (n < 0n || n > U64_MAX) throw new RecordError(`${name} out of u64 range: ${n}`);
}

export function validateRecord(r: AnchorRecord): void {
  if (!HEX_512.test(r.entryHashHex)) throw new RecordError("entryHashHex must be 128 lowercase hex chars");
  if (!HEX_512.test(r.policyHashHex)) throw new RecordError("policyHashHex must be 128 lowercase hex chars");
  if (!(r.decision in DECISION_CODE)) throw new RecordError(`unknown decision: ${String(r.decision)}`);
  assertU64("agentTokenId", r.agentTokenId);
  assertU64("registry index", r.registry[0]);
  assertU64("registry subindex", r.registry[1]);
}

// ── minimal deterministic CBOR writer (only the types this record uses) ──────

function head(major: number, n: bigint, out: number[]): void {
  const m = major << 5;
  if (n < 24n) out.push(m | Number(n));
  else if (n <= 0xffn) out.push(m | 24, Number(n));
  else if (n <= 0xffffn) out.push(m | 25, Number(n >> 8n), Number(n & 0xffn));
  else if (n <= 0xffffffffn) {
    out.push(m | 26);
    for (let s = 24n; s >= 0n; s -= 8n) out.push(Number((n >> s) & 0xffn));
  } else {
    out.push(m | 27);
    for (let s = 56n; s >= 0n; s -= 8n) out.push(Number((n >> s) & 0xffn));
  }
}

function text(s: string, out: number[]): void {
  const b = new TextEncoder().encode(s);
  head(3, BigInt(b.length), out);
  out.push(...b);
}

function bytes(b: Uint8Array, out: number[]): void {
  head(2, BigInt(b.length), out);
  out.push(...b);
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function encodeRecord(r: AnchorRecord): Uint8Array {
  validateRecord(r);
  const out: number[] = [];
  head(5, 7n, out);
  // Keys in deterministic order: all keys are one byte long, so bytewise order = a,d,h,k,p,r,v.
  text("a", out); head(0, r.agentTokenId, out);
  text("d", out); head(0, BigInt(DECISION_CODE[r.decision]), out);
  text("h", out); bytes(hexToBytes(r.entryHashHex), out);
  text("k", out); text(RECORD_KIND, out);
  text("p", out); bytes(hexToBytes(r.policyHashHex), out);
  text("r", out); head(4, 2n, out); head(0, r.registry[0], out); head(0, r.registry[1], out);
  text("v", out); head(0, BigInt(RECORD_VERSION), out);
  const enc = Uint8Array.from(out);
  if (enc.length > MAX_REGISTERED_DATA_SIZE) {
    throw new RecordError(`encoded record is ${enc.length} bytes, above ${MAX_REGISTERED_DATA_SIZE}`);
  }
  return enc;
}

// ── strict reader ─────────────────────────────────────────────────────────

class Reader {
  private pos = 0;
  private readonly b: Uint8Array;
  constructor(b: Uint8Array) {
    this.b = b;
  }

  private byte(): number {
    const v = this.b[this.pos];
    if (v === undefined) throw new RecordError("truncated record");
    this.pos += 1;
    return v;
  }

  head(): { major: number; n: bigint } {
    const first = this.byte();
    const major = first >> 5;
    const info = first & 0x1f;
    if (info < 24) return { major, n: BigInt(info) };
    const len = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : 0;
    if (len === 0) throw new RecordError(`unsupported CBOR additional info ${info}`);
    let n = 0n;
    for (let i = 0; i < len; i++) n = (n << 8n) | BigInt(this.byte());
    return { major, n };
  }

  take(n: number): Uint8Array {
    if (this.pos + n > this.b.length) throw new RecordError("truncated record");
    const s = this.b.slice(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }

  done(): boolean {
    return this.pos === this.b.length;
  }
}

function expect(r: Reader, major: number, what: string): bigint {
  const h = r.head();
  if (h.major !== major) throw new RecordError(`${what}: expected CBOR major ${major}, got ${h.major}`);
  return h.n;
}

function readText(r: Reader, what: string): string {
  const n = expect(r, 3, what);
  return new TextDecoder("utf-8", { fatal: true }).decode(r.take(Number(n)));
}

function readKey(r: Reader, want: string): void {
  const k = readText(r, "map key");
  if (k !== want) throw new RecordError(`expected key "${want}", got "${k}"`);
}

function readHash(r: Reader, what: string): string {
  const n = expect(r, 2, what);
  if (n !== 64n) throw new RecordError(`${what}: expected 64 bytes, got ${n}`);
  return bytesToHex(r.take(64));
}

export function decodeRecord(data: Uint8Array): AnchorRecord {
  if (data.length === 0) throw new RecordError("empty record");
  if (data.length > MAX_REGISTERED_DATA_SIZE) throw new RecordError("record above 256 bytes");
  const r = new Reader(data);
  if (expect(r, 5, "record") !== 7n) throw new RecordError("record must be a map of exactly 7 keys");
  readKey(r, "a"); const agentTokenId = expect(r, 0, "a");
  readKey(r, "d");
  const code = Number(expect(r, 0, "d"));
  const decision = CODE_DECISION.get(code);
  if (decision === undefined) throw new RecordError(`unknown decision code ${code}`);
  readKey(r, "h"); const entryHashHex = readHash(r, "h");
  readKey(r, "k");
  const kind = readText(r, "k");
  if (kind !== RECORD_KIND) throw new RecordError(`not an Ironproof decision record: kind "${kind}"`);
  readKey(r, "p"); const policyHashHex = readHash(r, "p");
  readKey(r, "r");
  if (expect(r, 4, "r") !== 2n) throw new RecordError("r must be [index, subindex]");
  const registry = [expect(r, 0, "r[0]"), expect(r, 0, "r[1]")] as const;
  readKey(r, "v");
  const version = expect(r, 0, "v");
  if (version !== BigInt(RECORD_VERSION)) throw new RecordError(`unsupported record version ${version}`);
  if (!r.done()) throw new RecordError("trailing bytes after record");
  const rec: AnchorRecord = { entryHashHex, policyHashHex, decision, agentTokenId, registry };
  // Canonical check: the only accepted bytes are the ones we would write.
  const again = encodeRecord(rec);
  if (bytesToHex(again) !== bytesToHex(data)) throw new RecordError("non-canonical encoding");
  return rec;
}
