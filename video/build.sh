#!/usr/bin/env bash
# Builds the OpenResolve intro video and its stills from source. See video/README.md.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
[ -n "${SKIP_RENDER:-}" ] || node render.mjs   # build/frames.mp4 (silent, near-lossless); SKIP_RENDER=1 reuses it
[ -f build/frames.mp4 ] || { echo "build/frames.mp4 is missing: run without SKIP_RENDER first" >&2; exit 1; }
python3 music.py build/music.wav       # build/music.wav (synthesized soundtrack)

assets=../website/assets
# Web MP4: H.264 + AAC, fast start, small enough to serve from the static site.
ffmpeg -y -loglevel error -i build/frames.mp4 -i build/music.wav -map 0:v -map 1:a \
  -c:v libx264 -preset veryslow -crf 26 -tune animation -pix_fmt yuv420p \
  -c:a aac -b:a 128k -movflags +faststart -shortest "$assets/intro.mp4"
# Poster: the title card.
ffmpeg -y -loglevel error -ss 6.5 -i build/frames.mp4 -frames:v 1 -vf scale=1280:720:flags=lanczos -q:v 3 "$assets/intro-poster.jpg"
# README teaser GIF: the identity graph forming after the reveal (22.9 s to 30.4 s).
ffmpeg -y -loglevel error -ss 22.9 -t 7.5 -i build/frames.mp4 \
  -vf "fps=10,scale=640:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=64:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" \
  ../docs/intro.gif
ls -lh "$assets/intro.mp4" "$assets/intro-poster.jpg" ../docs/intro.gif
