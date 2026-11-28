# OpenResolve website

Static product page (`index.html`) and docs (`docs/index.html`). No build step.

- Preview locally: `python -m http.server 4321 -d website` and open http://localhost:4321
- Deployed on Vercel with **Root Directory** set to `website` and framework preset **Other**. `vercel.json` turns on clean URLs and security headers.

Keep the docs in step with the main `README.md` when the API or settings change.
