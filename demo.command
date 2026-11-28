#!/usr/bin/env bash
# CE QUE CE SCRIPT FAIT QUE JE NE FAIS PAS MOI-MEME : via x402.sh, il donne ta cle testnet au gardien local, qui paie 5 CCD de test si Ironproof laisse passer ; l'attaquant de demo depense 10 CCD de test. Total ~15 CCD de test par prise.
# Demo pour la video : double-clic, ENTREE entre chaque etape. Tout est reel (testnet Concordium).
# In English: the step-by-step demo for the video (press Enter between steps). Runs x402.sh, so it needs the private engine/ folder and a testnet wallet key; about 15 test CCD per take.
set -euo pipefail
cd "$(dirname "$0")"
B=$'\033[1m'; D=$'\033[2m'; G=$'\033[1;32m'; R=$'\033[0m'
step() { printf '\n%s%s%s\n' "$B" "$1" "$R"; read -r -p "   ${D}press Enter to continue...${R} " _; }
clear
printf '%sIronproof x Concordium%s : agents that cannot pay without a reason\n' "$B" "$R"
step "1. Concordium knows WHO stands behind agent 1022 (live badge check)"
# shellcheck disable=SC2016  # the $ belongs to the JavaScript template, not to bash
curl -s "https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9YgRFnQXPC2H1vypoS?network=testnet" \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);console.log(`   agent ${j.token_id}  owner ${j.on_chain.owner_account.slice(0,10)}...  status ${j.on_chain.status}  badge_valid ${j.badge_valid}`)})'
step "2. The agent holds no key. It shops from three x402 sellers; Ironproof decides; then a thief with the stolen key attacks"
./x402.sh
step "3. Anyone can re-check the payment, without trusting Ironproof"
TX=$(grep '"kind":"payment"' custodian.log | tail -1 | sed -E 's/.*"txHash":"([0-9a-f]{64})".*/\1/')
DOS=$(grep '"kind":"payment"' custodian.log | tail -1 | sed -E 's/.*"dossier":"([^"]+)".*/\1/')
node src/relecteur.ts --tx "$TX" --dossier "$DOS" --verifiers ../ironproof --keylog ../ironproof/demo/keylog.json
printf '\n%sConcordium says who. Ironproof decides whether it pays, and proves why.%s\n' "$G" "$R"
