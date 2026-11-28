# Demo video

The submitted video (2 min 9 s) is built in code from `film/`, not screen-recorded:

| File | Role |
|---|---|
| `film/film.html` | The scenes (Three.js), timed by `film/timeline.json` |
| `film/vo/lines.txt` | The narration, word for word, read by a local voice (`film/voix.sh`, Kokoro) |
| `film/render.mjs` | Renders the frames headless (Puppeteer) |
| `film/mix.sh` | Joins frames and voice (ffmpeg) |

What the film shows comes from the live testnet run `live11230316` (see the README): the payment
`2959cca9…`, the refusals `05abb0e8…` (R3) and `2adce1a1…` (R1), the two stolen-key attacks refused
with HTTP 403, and the re-checker's real output on the payment (`VERIFIED`).

**Limits.** The film says one aloud: with a stolen key, coins can still move; the seller only refuses
to serve them, which is why the agent never holds the key. The others are stated in the README under
"What this does not prove", among them that on testnet the account identity comes from Concordium's
test identity provider, which asks for no documents.

The step-by-step terminal demo (`demo.command`) replays the same flow live; it needs the private
engine and a testnet wallet key.
