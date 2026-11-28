# Ironproof × Concordium — accountable agent decisions

Before an AI agent's action runs, Ironproof **allows or blocks** it against a formal policy
(a compliant action goes through without friction, a non-permitted one never runs), and seals
the decision (Ed25519 + ML-DSA-65 over SHA3-512). This project anchors each sealed decision on
Concordium, from the account that owns the agent in the Concordium Agent Registry, and gives
anyone a re-checker that does not need to trust Ironproof.

Concordium answers **who** stands behind an agent. Ironproof **decides** whether its action may run,
before it runs (allow or block), and seals **why**, in a form a stranger can re-check.

## Re-check it yourself (no trust in Ironproof needed)

```
npm ci
node src/relecteur.ts \
  --tx 2959cca98ac8cf6c9fac313c58c1c780ed6eb949d65933c62b9e749d0512dcb9 \
  --dossier dossiers/x402-screening-approved-live11230316.json \
  --verifiers verifiers
```

It reads the payment from a public Concordium testnet node, decodes the Ironproof decision carried in
its memo, matches it to the sealed dossier, asks Concordium's Agent Registry who owns agent 1022, and
runs the two independent verifiers in `verifiers/` (zero dependencies; provenance and hashes in
`verifiers/SOURCE.md`). Expected: 9 checks PASS, `VERIFIED`, exit 0. Point it at
`dossiers/x402-screening-unknown-live11230316.json` instead and it answers `REFUTED`.

**Whose key signed the dossier.** The seal verifier checks the signing key against Ironproof's key log
(`verifiers/keylog.json`), and the log against the Ironproof root pinned in
`verifiers/sceal/IRONPROOF_ROOT_FINGERPRINT`. Compare that pin with the value Ironproof publishes in DNS,
without trusting this repository:

```
dig +short TXT _sceal.ironproof.ai      # "sceal-root=v1 4f769f81…"
cat verifiers/sceal/IRONPROOF_ROOT_FINGERPRINT
```

A dossier re-signed with any other key answers `NOT AUTHORIZED` and `REFUTED`, even when its content is
unchanged.

The engine and the key custodian are not in this repository: the re-checker never needs them.

## What is here

| File | Role |
|---|---|
| `src/record.ts` | The on-chain record: deterministic CBOR, ≤ 256 bytes (176 for a real decision), strict decoder that rejects any non-canonical encoding |
| `src/dossier.ts` | Extracts verdict entries from a sealed Ironproof dossier |
| `src/chain.ts` | Concordium testnet: send a register-data transaction, read one back (finalized only) |
| `src/anchor-cli.ts` | Anchor one decision; dry run without a key |
| `src/relecteur.ts` | The re-checker (below) |
| `src/verify.ts` | The comparisons, network-free, three outcomes per check |

## The re-checker

```
node src/relecteur.ts --tx <hash> --dossier <sealed.json> --verifiers <dir>
```

Each answer comes from a source Ironproof does not control:

1. **On chain**: the transaction is finalized on Concordium and carries an Ironproof decision record.
2. **Points to the dossier**: one entry has the anchored hash, with the same decision and policy digest.
3. **Dossier intact, signed by Ironproof, verdict re-derived**: two independent verifiers (no Ironproof
   Python code) check the signatures and hash chain, check that the signing key is registered under
   Ironproof's published root (above), and re-derive the verdict from its own sealed inputs.
4. **Accountable owner**: the transaction sender owns the agent in the Agent Registry, and the agent is Active.

Exit `0` VERIFIED · `1` REFUTED · `3` INCOMPLETE (a check could not run — never reported as a pass).
A verifier that crashes, or that cannot authenticate the signing key, gives INCOMPLETE, never REFUTED or VERIFIED.
The owner lookup asks Concordium's hosted Agent Registry, which sometimes misses a call: the re-checker
tries it 3 times; if it still gets no answer, `sender-owns-agent` and `agent-active` read NOT_CHECKED
and the result is INCOMPLETE. Run it again.

## What this does not prove (stated up front)

- **Completeness.** The anchor proves a decision existed and was published by the agent's owner at
  that time. It does not prove every decision was anchored: an operator could omit one.
- **Testnet identity.** On testnet, the account identity comes from Concordium's test identity
  provider, which asks for no documents. The link to a human is real in structure, not in substance.
- **The badge** checks that the agent exists, is active and that its card is unchanged. It does not
  check the owner's identity attributes.
- **Agent lookup** goes through Concordium's hosted Agent Registry MCP server, not a direct contract read.
- **Testnet can be reset.** Anchors there are not permanent.
- **Demo key.** The dossiers here are signed with Ironproof's demo key (role `demo` in the key log:
  "demo receipts only -- synthetic data, never a client's"), registered under the published root.
  A production deployment signs with a key of its own, registered the same way.
- **The engine stays closed.** The re-checker re-derives each verdict from the sealed inputs; it
  does not show how the engine is built.

## Status (updated 2026-11-28)

- `tsc --noEmit`: 0 errors. `npm test`: 22/22 on 2026-11-28 (7 for the on-chain record, including real
  sealed receipts, one PROCEED and one BLOCK, and one test per comparison made to fail on purpose; 4 for the
  x402 payment checks, including wrong payee, underpaid and reused; 8 for how a verifier's exit is read,
  including a real Node crash, which must not read as REFUTED; 3 for the registry lookup retried on a miss).
- **Key check added on 2026-11-28.** Until then the seal verifier published here did not check whose key
  signed a dossier: a copy of `dossiers/x402-screening-approved-live11230316.json` re-signed with a fresh
  key re-checked `VERIFIED`. With the key log it answers `NOT AUTHORIZED`, `REFUTED`. All 14 anchored
  transactions listed in this repository's logs re-check `VERIFIED`, 9/9 checks each, with the key checked.
- **Agent registered on testnet**: token 1022 in the CIS-8004 registry <12802,0>, owner
  `3M6v4mdHoLE3AewnHn1q6TovZHcKFBdSCWa77B9JEMrtXz7CBJ`, tx `09d8c7daa11bb639b9540041412aed129bf5b0af7040f52195ff53716df7d271`.
- **First decision anchored**: the PROCEED of the wire-transfer demo (`dossiers/wire_receipt.json`), tx
  `f6d27b149302d065d8645063a9ea38eaa6959ebfa36b068ec9fedfb00c8aaddb` (176 bytes).
- Re-checker on that transaction: 9/9 checks PASS, VERIFIED (exit 0). Same transaction against
  the BLOCK dossier (`dossiers/wire_receipt_blocked.json`): `entry-in-dossier` FAIL, REFUTED (exit 1).
- **Live agent** (`src/agent.ts`, engine as a closed local service): 4 proposals, 2 allowed, 2 blocked
  (R3 unapproved recipient, R4 overdraft); all 4 sealed decisions anchored and re-checked VERIFIED
  (`agent-anchors.log`). A second run sent nothing and re-read the 4.
- **Badge**: card served at https://ironproof.ai/agents/ironproof-gate-demo.json (SHA-256
  `6cda05f5…a041`), pinned on chain (tx `43de82ff0e86f0077b5e64c29d4cef723773eaa37f93997d9dda1d74db3771bd`);
  Concordium's `/v1/check-badge/JyP9YgRFnQXPC2H1vypoS?network=testnet` returns `badge_valid: true`, no issues.
- **x402 payments** (`x402.sh`): three sellers answer 402. Ironproof allowed the approved one (5 CCD) and
  blocked an unapproved payee (R3) and a 250 CCD report above the 100 CCD per-purchase limit (R1).
  The allowed payment carries its sealed decision in the transfer memo (tx
  `e10c9f5665677293f761569e47a3a99b052540bde841d526c4a40db698065b0a`); the seller checked it on chain and
  served the data; the two refusals are anchored (`x402-anchors.log`). All three re-checked VERIFIED.
  On-chain balances after the run: approved seller 5 000 000 microCCD (exactly the one payment).
- **Current run** (`x402.sh`, run `live11230316`, 2026-11-23): same flow, with the policy labels corrected.
  The sealed policy is now named "Agent spending policy", the action kind "x402 purchase", and R1 reads
  "amount above the per-purchase limit without a second approval" (the earlier run sealed the labels of the
  bank demo, so its 250 CCD refusal read "$1,000,000" while the rule compared against the 100 CCD limit;
  the rules themselves did not change). PROCEED paid by the custodian (tx `2959cca9…`, seller HTTP 200);
  refusals anchored (R3 `05abb0e8…`, R1 `2adce1a1…`); 3/3 re-checked from the public export, 9/9 checks each,
  `VERIFIED`. Stolen-key attacks: direct payment `1cf84038…` and replay `ae507126…`, both HTTP 403, 2/2 refused.
  The run of 2026-11-07 below stays on chain and re-checks as before.
- **Enforced, not just traced** (`x402.sh`, run `live11070323`): the agent holds no key. The Ironproof
  custodian (`engine/custodian.ts`, private) builds the facts itself (balance read on chain, payee from its
  own list), pays only on PROCEED (tx `ad67a36e…`, seller served HTTP 200), and anchors refusals itself
  (R3 `a0bf5b21…`, R1 `7e515a50…`); 3/3 re-checked VERIFIED. The seller runs with `--require-ironproof`:
  a PROCEED bound to payee, amount and single use, re-checked by the independent verifiers.
- **Attacks with the stolen key, both refused (HTTP 403)**: direct payment with no decision
  (`587bb9e8…`, "the payment memo carries no Ironproof decision"); replay of a real PROCEED already
  used (`abc88797…`, "this decision already paid for a service"). `rogue.ts` exit 0 = 2/2 refused.
  Limit: the seller refuses SERVICE; the attacker's CCD still left. Stopping the money itself is lock 1.
