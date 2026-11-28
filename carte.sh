#!/usr/bin/env bash
# CE QUE CE SCRIPT FAIT QUE JE NE FAIS PAS MOI-MEME : il lit ta cle de compte testnet (le .export dans Telechargements) et envoie, en ton nom, une transaction Concordium testnet qui epingle l'empreinte de la carte de l'agent 1022.
# Il refuse d'envoyer si la carte servie sur ironproof.ai n'est pas identique, octet pour octet, au fichier local.
# In English: pins the SHA-256 of the agent card served at ironproof.ai on chain (one testnet transaction). Refuses to send if the served card differs, byte for byte, from agent/ironproof-gate-demo.json.
set -euo pipefail
cd "$(dirname "$0")"
OWNER=3M6v4mdHoLE3AewnHn1q6TovZHcKFBdSCWa77B9JEMrtXz7CBJ
KEY=auto
if [ -f "$HOME/Downloads/$OWNER.export" ]; then
  KEY="$HOME/Downloads/$OWNER.export"
fi
node src/set-uri-cli.ts --card agent/ironproof-gate-demo.json --uri https://ironproof.ai/agents/ironproof-gate-demo.json --token "$(tr -d '[:space:]' < agent/token.txt)" --owner "$OWNER" --key "$KEY"
