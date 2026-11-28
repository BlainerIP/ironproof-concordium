#!/usr/bin/env bash
# CE QUE CE SCRIPT FAIT QUE JE NE FAIS PAS MOI-MEME : il publie en production sur Vercel (projet ironproof-concordium-film, compte de Dom) la page du film, accessible a quiconque a le lien.
# In English: assembles the film page (index.html, the rendered film, its logo and a poster frame) and deploys it to Vercel production (project ironproof-concordium-film).
set -euo pipefail
cd "$(dirname "$0")"
OUT="${1:?dossier de sortie vide (hors depot)}"
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT")" ]; then echo "$OUT n'est pas vide : refuse" >&2; exit 2; fi
mkdir -p "$OUT"
cp index.html "$OUT/index.html"
cp ../ironproof-concordium-film.mp4 "$OUT/film.mp4"
cp ../mark.svg "$OUT/mark.svg"
ffmpeg -v error -y -ss 3.2 -i ../ironproof-concordium-film.mp4 -frames:v 1 -q:v 3 "$OUT/poster.jpg"
cd "$OUT" && vercel deploy --prod --yes
