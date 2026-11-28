# Verify a Sceal dossier yourself

A dossier is a sealed evidence file. This tool tells you whether **anything in it changed** since
it was sealed — a single altered character anywhere is detected.

You do not need to trust us to run it. This verifier shares **no code** with the software that
produced the dossier: different language, different runtime, different cryptographic library. It
was written from the published format specification ([`../SPEC_CANON.md`](../SPEC_CANON.md)).

## Running it

You need [Node.js](https://nodejs.org) **24 or newer**. Nothing else — no `npm install`, no build
step, no account, no internet connection.

```bash
node verify.ts dossier.json --keylog keylog.json        # the key enrolled under the pinned Ironproof root
node verify.ts dossier.json --expect-key KEY.json       # or: a key you obtained yourself
```

`--keylog` (2026-11-25) reads a key transparency log (SPEC_CANON §10) with this verifier's own code
(`keylog.ts`): every entry's hash, the chain, the root's signatures, each registration's proof of
possession. The log's root must be the pinned Ironproof root (`../IRONPROOF_ROOT_FINGERPRINT`, the
value published in DNS at `_sceal.ironproof.ai`; `--expect-root FP` pins another). Then:
a key the root enrolled and never retired gives **VERIFIED, 0**; an unknown key, another root or a log
that does not verify gives **FAILED, 1**; a **retired** key gives **INTACT, 4** — whether the seal
predates the retirement needs the RFC 3161 tokens, which this verifier does not re-check
(`sceal verify --keylog` does).

`KEY.json` holds the public keys you expect the dossier to be signed with (`{"ed25519": hex,
"mldsa65": hex}`), obtained from somewhere other than the dossier itself. Without it the tool says
`INTACT` and exits `4`: the dossier carries its own public key, so a document re-signed by a forger
with the forger's own key is intact too (found 2026-11-25; until then this tool said VERIFIED, exit 0).

```
VERIFIED  10 entries  (Ed25519 + ML-DSA-65 + SHA3-512 chain intact)
sealed by  liboqs 0.15.0 / python 0.15.0, sceal-canonical-json/1.0
key        MATCHES the expected key (KEY.json). This verifier does not read key logs (§10).
checked by an independent implementation of SPEC_CANON.md — no Sceal code involved
```

To convince yourself it is not simply printing `VERIFIED` at everything, change any single
character inside the file and run it again.

| Exit code | Meaning |
|---|---|
| `0` | **VERIFIED** — every entry is intact, correctly ordered, correctly signed, by the expected key |
| `1` | **FAILED** — the file was altered, or it is signed by a key other than the expected one (KEY MISMATCH) |
| `2` | **CANNOT VERIFY** — unreadable file, this Node is too old (see below), or the key file sits beside the dossier |
| `4` | **INTACT** — chain and signatures sound, but no `--expect-key`: whose key it is was not checked |

`2` is deliberately not `0` and not `1`. On a Node older than 24 the post-quantum signature cannot
be checked at all, so the tool **refuses to give a verdict** rather than validate only half the
seal and report success. "I could not check" must never be mistaken for "it is fine".

## What a `VERIFIED` result does and does not tell you

**It establishes** that the entries present are what was sealed: none was edited, reordered,
inserted, or removed from the start or the middle, each entry is cryptographically chained to the
one before it, and both signatures — classical (Ed25519) and post-quantum (ML-DSA-65, FIPS 204) —
check out against the public keys carried in the file. Breaking this requires breaking **both**
signature schemes.

**One removal it cannot see on its own: the LAST entries.** Cutting entries off the end leaves a
shorter chain that is still intact, and this tool still prints `VERIFIED`. Measured 2026-11-19 on a
76-entry dossier: edit one entry → exit 1, remove the first → exit 1, remove a middle one → exit 1,
remove the last → **exit 0**. Seeing a cut end needs something outside the file that remembers how
long the chain was (a witness, or the entry count published elsewhere).

**It does not establish** that the recorded observations were true, that the timestamps are
accurate (they are self-declared unless the dossier carries an RFC 3161 token), or that the keys
belong to any particular person or organisation. A dossier proves integrity, not honesty. Those
limits are stated in full in [`../SPEC_CANON.md` §9](../SPEC_CANON.md).

**Scope: this tool reads dossiers only.** The key transparency log and its root anchoring
([§10](../SPEC_CANON.md), including `attest` entries and the `sceal-root=v1` record) are a
**separate artifact** and are entirely outside what this verifier checks. So a `VERIFIED` here
carries no opinion whatsoever about whose keys signed the file — that question is answered by a key
log, and confirming a root anchor additionally requires the network. Stated because the alternative
is a reader assuming a verifier covers everything the specification describes.

## Checking this tool itself

```bash
node test.ts                    # 59 checks, both directions
node test.ts /path/to/mine.json # against your own dossiers
```

The suite verifies real dossiers, and separately confirms that each tampering it lists is
refused — altered content, altered hashes, either signature flipped, entries reordered, a broken
chain link, a swapped public key, a backdated timestamp. Cutting the last entries is NOT in that
list, because it is not refused (see above). Each mutation is additionally checked to
have genuinely modified the document, so that no refusal passes vacuously.

## For implementers

`verify.ts` is ~460 lines of dependency-free TypeScript and is meant to be read. The three places
a re-implementation typically goes wrong, all of them silent:

1. **Numbers.** `1.0` and `1` are different documents with different hashes. JavaScript has one
   numeric type, so this file ships its own JSON reader that preserves each number exactly as it
   was written rather than using `JSON.parse`.
2. **Key ordering.** Keys sort by Unicode **code point**. JavaScript's default string comparison
   sorts by UTF-16 code unit, which disagrees on emoji and other astral characters.
3. **Escaping.** The output is pure ASCII, and the boundary is `0x7E` — **not** "non-ASCII". U+007F
   (DEL) is an ASCII character and is still escaped.

Getting any of these wrong yields a verifier that agrees on ordinary documents and disagrees on
accented text, emoji, or whole-valued floats — the failure mode that looks like tampering.

The format resembles RFC 8785 (JCS) but **is not JCS**; §2.3 of the specification lists the four
measured divergences.
