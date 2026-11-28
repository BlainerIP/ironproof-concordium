# Path to production — from testnet to mainnet and real users

Draft for the Encode final submission (field "Your path to mainnet"). Every step names what exists
today on testnet, and what it takes to close it. The limits listed in `README.md` are the gaps this
path closes, in order.

## What already runs (testnet, updated 2026-11-28)

- Agent 1022 registered in the Concordium Agent Registry, badge valid (`check-badge` returns `badge_valid: true`).
- The agent holds no key. A custodian pays over x402 only on an Ironproof allow, with the sealed
  decision in the payment memo, and anchors every block on chain.
- Sellers serve only a payment that carries an allow bound to that payee, that amount, used once:
  2/2 stolen-key attacks refused (HTTP 403).
- Anyone can re-check any payment from a public node with two independent verifiers: 9/9 checks, `VERIFIED`.
  The signing key is checked against Ironproof's key log, under the root Ironproof publishes in DNS
  (`_sceal.ironproof.ai`); a dossier re-signed with another key answers `REFUTED`.

## What it takes to go live

### 1. Real identity behind the agent
**Today:** the owner account comes from Concordium's test identity provider, which asks for no documents.
The badge checks that the agent exists, is active and that its card is unchanged, not who owns it.
**Mainnet:** the owner opens a mainnet account through a Concordium identity provider, so the agent
is backed by a verified person or company. The custodian then asks for a zero-knowledge proof of
the attributes a policy needs (for example: a company, in an allowed jurisdiction) before it pays,
with Concordium ID / Verify and Access, and nothing else about the owner is revealed.

### 2. The key, held by construction
**Today:** the custodian's key file also exists on the operator's machine, so "only the custodian
holds the key" is true by setup, not by construction.
**Mainnet:** the key moves into a hardware or cloud key store that signs only for the custodian
process. The agent and the operator can ask for a payment; neither can sign one.

### 3. Every decision accounted for
**Today:** the anchor proves a decision existed and was published by the agent's owner. It does not
prove every decision was anchored: an operator could leave one out.
**Mainnet:** each on-chain record carries a sequence number and the hash of the previous one, so a
missing decision shows as a gap anyone can see. At volume, decisions are anchored in batches under
one root per period, so the on-chain cost does not grow with every call.

### 4. Fewer things to trust
**Today:** the agent lookup goes through Concordium's hosted Agent Registry MCP server.
**Mainnet:** the re-checker reads the registry contract directly from a node, so a re-check depends
on the chain and the two open verifiers only.

### 5. A seller check anyone can drop in
**Today:** the seller check (`--require-ironproof`) lives in this repository's demo seller.
**Mainnet:** it ships as a small x402 middleware a seller adds in a few lines: it refuses service
unless the payment carries a valid allow for that payee, that amount, used once.

### 6. Records that stay
Testnet can be reset; mainnet anchors are permanent. That is what makes a record useful to an
auditor, an insurer or a regulator years later (for example, the record keeping of EU AI Act Art. 12).

## Who uses it first

Teams that already run agents that pay (x402 buyers, agent marketplaces) and need each payment to be
allowed or blocked against their policy before the money moves, with a record of why that anyone can
re-check. The first step is one such team on mainnet, with its own
spending policy, its own agent and its own sellers, re-checked by someone who does not trust us.

## What stays closed

The engine and the custodian stay private. Nothing in the re-check needs them: every verdict is
re-derived from its own sealed inputs by verifiers published in this repository.
