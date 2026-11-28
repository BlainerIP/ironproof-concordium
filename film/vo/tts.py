"""Local Kokoro synthesis, one take per line of vo/lines.txt -> vo/l<N>.wav, then one preview file.

Free, on this Mac (models in ~/.cache/hyperframes/tts). A take is never cut or re-joined:
a line that sounds wrong is rewritten and regenerated.
"""
import os
import sys

import numpy as np
import soundfile as sf
from kokoro_onnx import EspeakConfig, Kokoro

HERE = os.path.dirname(os.path.abspath(__file__))
M = os.path.expanduser("~/.cache/hyperframes/tts")
ESPEAK = EspeakConfig(lib_path="/opt/homebrew/lib/libespeak-ng.dylib", data_path="/opt/homebrew/share/espeak-ng-data")
k = Kokoro(M + "/models/kokoro-v1.0.onnx", M + "/voices/voices-v1.0.bin", espeak_config=ESPEAK)
voice = sys.argv[1] if len(sys.argv) > 1 else "am_michael"
speed = float(sys.argv[2]) if len(sys.argv) > 2 else 1.0

with open(os.path.join(HERE, "lines.txt"), encoding="utf-8") as fh:
    lines = [ln.strip() for ln in fh if ln.strip()]
parts = []
sr_all = None
for i, txt in enumerate(lines):
    samples, sr = k.create(txt, voice=voice, speed=speed, lang="en-us")
    sf.write(os.path.join(HERE, f"l{i}.wav"), samples, sr)
    print(f"l{i:02d} {len(samples) / sr:5.2f}s  {txt[:60]}")
    sr_all = sr
    parts.append(samples)
    parts.append(np.zeros(int(0.6 * sr), dtype=samples.dtype))  # breath between lines
preview = np.concatenate(parts)
sf.write(os.path.join(HERE, "preview.wav"), preview, sr_all)
print(f"preview.wav  {len(preview) / sr_all:.1f}s, voice {voice}, speed {speed}")
