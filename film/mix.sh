#!/usr/bin/env bash
# Pose la voix (vo/l<N>.wav, Kokoro local) sur le film muet, chaque phrase a son debut lu dans timeline.json.
# Voix seule, aucun bruitage (ordre Dom 2026-10-09 : le son ne doit pas etre agressant). Sortie : ironproof-concordium-film.mp4
# In English: lays the voice (vo/l<N>.wav, local Kokoro TTS) over the silent film, each line at its start time from timeline.json. Voice only, no sound effects. Output: ironproof-concordium-film.mp4
set -euo pipefail
cd "$(dirname "$0")"
DUR=$(python3 -c "import json;print(json.load(open('timeline.json'))['duration'])")
STARTS=$(python3 -c "import json;print(' '.join(str(s) for s in json.load(open('timeline.json'))['starts']))")
in=(); f=""; mix=""; n=0
for a in $STARTS; do
  ms=$(python3 -c "print(int(round($a*1000)))")
  in+=(-i "vo/l$n.wav")
  f+="[$((n+1)):a]aresample=48000,pan=stereo|c0=c0|c1=c0,adelay=${ms}|${ms}[v$n];"
  mix+="[v$n]"
  n=$((n+1))
done
ffmpeg -y -v error -i film-silent.mp4 "${in[@]}" \
  -filter_complex "${f}${mix}amix=inputs=$n:normalize=0,apad,atrim=duration=$DUR,loudnorm=I=-16:TP=-1.5[a]" \
  -map 0:v -map "[a]" -c:v copy -c:a aac -b:a 192k -movflags +faststart -t "$DUR" ironproof-concordium-film.mp4
echo MIX_OK
