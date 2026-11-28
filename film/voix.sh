#!/usr/bin/env bash
# CE QUE CE SCRIPT FAIT QUE MON BAC A SABLE M'EMPECHE DE FAIRE : il cree un environnement Python local (film/.venv), y installe kokoro-onnx depuis PyPI, puis genere la voix du film sur ton Mac (gratuit) et ouvre l'extrait.
# In English: creates a local Python environment (film/.venv), installs kokoro-onnx from PyPI, generates the film's voice on this Mac (free, offline after install) and opens a sample.
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ] || ! .venv/bin/python -c "import kokoro_onnx" 2>/dev/null; then
  uv venv -q --python 3.12 --managed-python --clear .venv
  uv pip install -q --python .venv/bin/python kokoro-onnx soundfile numpy
fi
.venv/bin/python vo/tts.py "${1:-am_michael}" "${2:-1.0}"
open vo/preview.wav
