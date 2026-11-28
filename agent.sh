#!/usr/bin/env bash
# CE QUE CE SCRIPT FAIT QUE JE NE FAIS PAS MOI-MEME : il lit ta cle de compte testnet (le .export dans Telechargements) et envoie, en ton nom, une transaction Concordium testnet par decision de l'agent (4 au premier passage, 0 ensuite : une decision deja ancree est relue, pas renvoyee).
# Lance le moteur Ironproof en local (127.0.0.1:8787) s'il ne tourne pas, fait agir l'agent, ancre et relit chaque decision.
# In English: starts the Ironproof engine locally if needed, lets the demo agent act, anchors each decision on testnet and re-checks it (4 transactions on the first run, 0 afterwards: an anchored decision is re-read, not re-sent).
set -euo pipefail
cd "$(dirname "$0")"
OWNER=3M6v4mdHoLE3AewnHn1q6TovZHcKFBdSCWa77B9JEMrtXz7CBJ
KEY=auto
if [ -f "$HOME/Downloads/$OWNER.export" ]; then
  KEY="$HOME/Downloads/$OWNER.export"
fi
STARTED=""
if ! curl -s -m 2 -o /dev/null -X POST http://127.0.0.1:8787/ping; then
  ../ironproof/.venv/bin/python engine/gate_service.py 2> gate.log &
  STARTED=$!
  trap 'kill "$STARTED" 2>/dev/null || true' EXIT
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if curl -s -m 2 -o /dev/null -X POST http://127.0.0.1:8787/ping; then break; fi
    sleep 1
  done
fi
node src/agent.ts --key "$KEY"
