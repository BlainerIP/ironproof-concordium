#!/usr/bin/env bash
# CE QUE CE SCRIPT FAIT QUE JE NE FAIS PAS MOI-MEME : il donne ta cle de compte testnet (le .export dans Telechargements) au gardien Ironproof local, qui PAIE en ton nom 5 CCD de test au vendeur approuve si Ironproof laisse passer et ancre les refus ; puis l'attaquant de demo utilise la meme cle pour 2 paiements pirates de 5 CCD (10 CCD de test perdus, c'est le prix de la preuve).
# Lance le moteur, le gardien des cles et trois vendeurs x402 en local, fait acheter l'agent (qui n'a AUCUNE cle), lance les deux attaques, puis arrete tout.
# In English: starts the Ironproof engine, the key custodian and three x402 sellers locally; the agent (which holds no key) buys, the custodian pays only on an Ironproof allow and anchors every block; then a demo attacker uses the same key twice (direct payment, replayed approval). Testnet CCD only. Needs the private engine/ folder, which is not published.
set -euo pipefail
cd "$(dirname "$0")"
OWNER=3M6v4mdHoLE3AewnHn1q6TovZHcKFBdSCWa77B9JEMrtXz7CBJ
UNKNOWN=446NiwZjaHUrAy23irACLDmwzZsUWQngUAvmeZ7i2fAQaMfzcY
KEY="$HOME/Downloads/$OWNER.export"
if [ ! -s agent/provider.txt ] || [ ! -f "$KEY" ]; then
  echo "needs agent/provider.txt (the seller address) and $KEY" >&2
  exit 2
fi
PROVIDER=$(tr -d '[:space:]' < agent/provider.txt)
printf '["%s"]\n' "$PROVIDER" > agent/approved-payees.json
RUN="live$(date +%m%d%H%M)"
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true' EXIT
../ironproof/.venv/bin/python engine/gate_service.py 2> gate.log & PIDS+=($!)
node engine/custodian.ts --key "$KEY" --payees agent/approved-payees.json 2> custodian-run.log & PIDS+=($!)
node src/x402-provider.ts --pay-to "$PROVIDER" --price-ccd 5 --port 8788 --require-ironproof ../ironproof --keylog ../ironproof/demo/keylog.json 2> provider-8788.log & PIDS+=($!)
node src/x402-provider.ts --pay-to "$UNKNOWN" --price-ccd 5 --port 8789 --name unknown-screening 2> provider-8789.log & PIDS+=($!)
node src/x402-provider.ts --pay-to "$PROVIDER" --price-ccd 250 --port 8790 --name premium-report 2> provider-8790.log & PIDS+=($!)
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
  if curl -s -m 2 -o /dev/null http://127.0.0.1:8790/data \
     && curl -s -m 2 -o /dev/null -X POST http://127.0.0.1:8787/ping \
     && curl -s -m 2 -o /dev/null -X POST http://127.0.0.1:8786/x; then break; fi
  sleep 1
done
node src/agent-x402.ts --run "$RUN"
echo
echo "=== attacks: someone stole the key and skips Ironproof ==="
node src/rogue.ts --key "$KEY" --seller http://127.0.0.1:8788/data --pay-to "$PROVIDER" --replay-dossier "dossiers/x402-screening-approved-$RUN.json"
