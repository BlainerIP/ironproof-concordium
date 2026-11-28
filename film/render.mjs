// Rend film.html image par image : `node render.mjs stills 3 8 15` ou `node render.mjs video 30`.
// Prerequis : `npm install puppeteer-core@23` ici, Chrome installe, et `python3 -m http.server 8766`
// lance dans ce dossier. Puis `./mix.sh` pose la voix (vo/tts.py, Kokoro local + espeak-ng Homebrew).
import puppeteer from 'puppeteer-core';
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

// Le logo du film n'est pas dessine ici : mark.svg est une copie octet pour octet du logo de la marque.
// Le film du 7 nov. a ete rendu avec l'ancien logo chrome parce que rien ne comparait les deux (Dom, 2026-11-23).
// Dans le monorepo, on refuse de rendre s'ils divergent ; dans le depot public (sans ironproof/brand), on le dit.
const MARQUE = new URL('../../ironproof/brand/ironproof-logo.svg', import.meta.url);
const FILM_MARK = new URL('./mark.svg', import.meta.url);
if (existsSync(MARQUE)) {
  if (!readFileSync(MARQUE).equals(readFileSync(FILM_MARK))) {
    console.error('RENDER REFUSED: mark.svg differe de ironproof/brand/ironproof-logo.svg ; recopier le fichier de la marque');
    process.exit(2);
  }
} else {
  console.log('logo: source de la marque absente ici, mark.svg rendu tel quel (non compare)');
}

const [mode = 'stills', ...rest] = process.argv.slice(2);
const browser = await puppeteer.launch({
  executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  headless: 'new',
  args: ['--use-angle=metal', '--enable-gpu', '--hide-scrollbars', '--window-size=1920,1080'],
});
try {
  const page = await browser.newPage();
  page.on('pageerror', (e) => console.error('PAGE ERROR', e.message));
  await page.setViewport({ width: 1920, height: 1080, deviceScaleFactor: 1 });
  await page.goto('http://localhost:8766/film.html', { waitUntil: 'networkidle0', timeout: 60000 });
  await page.waitForFunction('window.__ready === true', { timeout: 60000 });

  if (mode === 'stills') {
    for (const s of rest) {
      const t = Number(s);
      await page.evaluate((x) => window.renderAt(x), t);
      writeFileSync(`still_${String(t).padStart(5, '0')}.png`, await page.screenshot({ type: 'png' }));
      console.log('still', t);
    }
  } else {
    const fps = Number(rest[0] || 30);
    const dur = await page.evaluate(() => window.DURATION);
    const n = Math.round(dur * fps);
    const ff = spawn('ffmpeg', ['-y', '-f', 'image2pipe', '-framerate', String(fps), '-i', '-',
      '-c:v', 'libx264', '-preset', 'slow', '-crf', '16', '-pix_fmt', 'yuv420p', '-movflags', '+faststart', 'film-silent.mp4'],
      { stdio: ['pipe', 'ignore', 'inherit'] });
    for (let i = 0; i < n; i++) {
      await page.evaluate((x) => window.renderAt(x), i / fps);
      const buf = await page.screenshot({ type: 'jpeg', quality: 95 });
      if (!ff.stdin.write(buf)) await new Promise((r) => ff.stdin.once('drain', r));
      if (i % 150 === 0) console.log(`frame ${i}/${n}`);
    }
    ff.stdin.end();
    const rc = await new Promise((r) => ff.on('close', r));
    console.log('ffmpeg rc', rc);
    if (rc !== 0) process.exitCode = 1;
  }
} catch (e) {
  console.error('RENDER FAILED', e instanceof Error ? e.message : String(e));
  process.exitCode = 1;
} finally {
  await browser.close();
}
