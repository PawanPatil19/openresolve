// Renders video/scene.html frame by frame with Playwright and pipes the frames to ffmpeg.
//
//   node video/render.mjs                 # full video -> video/build/frames.mp4 (no audio)
//   node video/render.mjs --stills 3,12,30 # PNG stills -> video/build/still-<t>.png
//
// Requires Playwright (with Chromium) and ffmpeg. See video/README.md for the full build.
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, 'build');
mkdirSync(out, { recursive: true });
const FPS = Number(process.env.FPS || 30);

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
await page.goto(pathToFileURL(join(here, 'scene.html')).href + '?capture');
await page.evaluate(async () => {
  await Promise.all(['800 100px Inter', '600 30px Inter', '500 30px "JetBrains Mono"'].map((f) => document.fonts.load(f)));
  await document.fonts.ready;
});
const canvas = page.locator('#c');

const stillsArg = process.argv.indexOf('--stills');
if (stillsArg !== -1) {
  const list = process.argv[stillsArg + 1];
  if (!list) { console.error('usage: node video/render.mjs --stills 4,12.5,33'); process.exit(2); }
  for (const t of list.split(',').map(Number)) {
    await page.evaluate((x) => window.render(x), t);
    await canvas.screenshot({ path: join(out, `still-${t}.png`) });
  }
} else {
  const duration = await page.evaluate(() => window.DURATION);
  const frames = Math.round(duration * FPS);
  const ff = spawn('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'image2pipe', '-framerate', String(FPS), '-c:v', 'png', '-i', '-',
    '-c:v', 'libx264', '-preset', 'slow', '-crf', '18', '-pix_fmt', 'yuv420p', join(out, 'frames.mp4')], { stdio: ['pipe', 'inherit', 'inherit'] });
  for (let i = 0; i < frames; i++) {
    await page.evaluate((x) => window.render(x), i / FPS);
    const png = await canvas.screenshot({ type: 'png' });
    if (!ff.stdin.write(png)) await new Promise((r) => ff.stdin.once('drain', r));
    if (i % (FPS * 5) === 0) console.log(`frame ${i}/${frames}`);
  }
  ff.stdin.end();
  await new Promise((r, j) => ff.on('close', (c) => (c === 0 ? r() : j(new Error(`ffmpeg exited ${c}`)))));
}
await browser.close();
