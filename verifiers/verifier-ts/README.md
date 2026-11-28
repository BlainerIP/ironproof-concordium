# Ironproof verdict verifier — independent implementation

Re-derives an Ironproof verdict from a sealed dossier, without running Ironproof code.

```bash
node verify-verdict.ts ../inquest_dossier.json      # tribunal verdicts
node verify-verdict.ts ../demo/receipts_bank.json        # GovGate receipts
node verify-ledger.ts  <ledger-dossier.json> --expect-key KEY.json --expect-policy SHA3HEX
                                                         # client-path decision ledger (§6.8);
                                                         # without both pins: INTACT, exit 4
```

`verify-ledger.ts` re-checks the ledger a `GovernedExecutor` seals (`DecisionLedger.export_dossier`):
the chain and both signatures, the policy digest and the pinned compiler on every entry, each
verdict re-derived from its own action (§8.2, the SAME derivation `verify-verdict.ts` uses,
imported), and each outcome consistent with it -- an action that ran must follow a
`PROCEED_COMMITTED` entry for the same action. `tests/test_ledger_verifiers_agree.py` holds it
to the reference, `inquest/recheck_ledger.py`, on real ledgers and on forgeries. It does not
establish that the ledger is complete: an entry never written, or a whole file deleted, leaves
nothing to check.

Zero dependencies, zero build step. Node ≥ 24 runs TypeScript directly; the only imports are
`node:fs`, `node:crypto`, and the canonical encoder from `../sceal/verifier-ts/verify.ts` —
which is **imported, never reimplemented**. A second copy of `SPEC_CANON.md` §2 living here
would be exactly the defect this verifier exists to hunt.

## Two questions, two tools

| Question | Tool |
|---|---|
| Has this document moved since it was sealed? | `sceal/verifier-ts/verify.ts` |
| Does each verdict follow from its own sealed inputs? | **this** |

They are different, and conflating them is what let a dossier whose sealed verdict said
PROCEED for a destructive, out-of-scope tool pass every shipped verifier with `VERIFIED, exit
0` — with the contradicting policy two entries away in the same file. Run both.

## Exit codes

```
0  VERIFIED       every verdict follows from its own sealed inputs
1  REFUTED        one does not
2  REFUSED        cannot be judged: different decider, or the wrong policy
3  INDETERMINATE  the dossier does not carry what re-derivation needs
2  cannot verify / usage
```

**No refusal exits 0.** "Could not judge" must not be spendable as "judged fine".

## What it does not establish

Read `../SPEC_VERDICT.md` §10 before quoting a green result. In short: for **tribunal**
verdicts only the math seat is re-derived — the intent and behavior seats are not functions of
the record and nothing here covers them. **GovGate** receipts are re-derived in full. Neither
says anything about whether the recorded action is what actually happened.

## Why this file exists

A specification nobody has implemented twice is a draft with confidence. This was written from
`../SPEC_VERDICT.md` and disagreed with the reference implementation in five places, including
one real defect in the shipped code — two different canonical encodings, latent because
everything shipped today is ASCII. The list is in §11 of the spec, and the header of
`verify-verdict.ts` carries the short version.

`../tests/test_differential_ts.py` runs both implementations over a corpus covering all four
outcomes and fails if they disagree. That obligation, not the document, is what keeps the two
honest.
