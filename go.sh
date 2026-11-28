#!/usr/bin/env bash
# CE QUE CE SCRIPT FAIT QUE JE NE FAIS PAS MOI-MEME : il lit ta cle de compte testnet (le fichier .export du portefeuille) et signe + envoie, en ton nom, sur le reseau de test Concordium :
#   1) l'inscription de notre agent au registre (une seule fois : saute si agent/token.txt existe),
#   2) l'ancrage de la decision PROCEED du demo de virement au nom de cet agent,
# puis relit cette transaction avec le relecteur independant.
# In English: registers the demo agent in Concordium's Agent Registry (once), anchors the PROCEED decision of the wire-transfer demo under that agent, then re-checks the transaction with the independent re-checker. Signs with your testnet wallet key; the key is read in place, never copied into the repository.
set -euo pipefail
cd "$(dirname "$0")"
OWNER=3M6v4mdHoLE3AewnHn1q6TovZHcKFBdSCWa77B9JEMrtXz7CBJ
# La cle reste ou le portefeuille l'a deposee (Telechargements) ; rien n'est copie dans le depot.
KEY=auto
if [ -f "$HOME/Downloads/$OWNER.export" ]; then
  KEY="$HOME/Downloads/$OWNER.export"
fi
if [ ! -f agent/token.txt ]; then
  node src/register-cli.ts --card agent/ironproof-gate-demo.json --uri https://ironproof.ai/agents/ironproof-gate-demo.json --owner "$OWNER" --key "$KEY"
fi
TOKEN=$(tr -d '[:space:]' < agent/token.txt)
# Une decision s'ancre une fois : un deuxieme ancrage du meme recu ne prouve rien de plus et
# donne deux transactions pour une seule decision. On relit la premiere au lieu d'en creer une autre.
if [ -f anchors.log ] && grep -q '^anchored' anchors.log; then
  TX=$(awk '/^anchored/ {print $3; exit}' anchors.log)
  echo "already anchored (tx $TX): re-checking only"
  node src/relecteur.ts --tx "$TX" --dossier dossiers/wire_receipt.json --verifiers ../ironproof --keylog ../ironproof/demo/keylog.json
  exit $?
fi
node src/anchor-cli.ts --dossier dossiers/wire_receipt.json --seq 1 --agent "$TOKEN" --key "$KEY" | tee anchors.log.tmp
TX=$(awk '/^anchored/ {print $3}' anchors.log.tmp)
cat anchors.log.tmp >> anchors.log
rm -f anchors.log.tmp
if [ -z "$TX" ]; then
  echo "no anchoring transaction found in the output" >&2
  exit 1
fi
node src/relecteur.ts --tx "$TX" --dossier dossiers/wire_receipt.json --verifiers ../ironproof --keylog ../ironproof/demo/keylog.json
