![RepoGuard — Oncilla Digital Archive, illustrative cover](docs/brand/cover.jpg)

# RepoGuard

**A local workbench for reviewing a repository before you share it.**

[Open RepoGuard](https://oncillaa.github.io/flagships/repoguard/) · [Русский](README.ru.md) · [Mobile screenshot](docs/mobile.png) · [MIT](LICENSE)

![RepoGuard desktop workbench, showing a synthetic repository and a redacted finding](docs/desktop.png)

## Try it in a minute

1. **Open the demo.** The initial report comes from nine fabricated sample files. No device files have been selected.
2. **Choose a source folder** for full relative paths, or choose individual files. On phones where a folder picker is unavailable, the file picker is enough to get started.
3. **Review a finding.** Filter by priority or type, inspect its rule and suggested action, then review the indicated line in your own editor. RepoGuard never changes the file.
4. **Export JSON or Markdown.** By default, file names in exports are replaced with numbered labels. You can opt into relative paths when sharing within a trusted team. Matched values, package names, source text and raw parser errors are not exported.
5. **Clear session.** This discards the in-memory report. Reloading returns to the synthetic demo.

## What it checks

| Signal | Example | What it does not prove |
| --- | --- | --- |
| Credential-like text | Literal secrets, provider token patterns, private-key headers | Whether a credential is real, active or exposed |
| Configuration | TLS overrides, mutable GitHub Action references, broad workflow permissions, floating container tags | Exploitability or the safety of a complete deployment |
| Dependencies | Selected npm, Deno, Python, Cargo, Go and Composer manifests; declared counts and loose versions where supported | Installed/transitive versions, current CVEs or complete dependency resolution |
| Project hygiene | README, license, test markers, CI configuration, lockfile, manifest, ignore file | Test coverage, whether a build passes, or legal suitability of a license |

These checks are a **review queue**, not a security score. Missing evidence is reported relative to the selected files. Monorepos may share a lockfile; loose-file imports cannot reconstruct directories. A report without findings is not a clean bill of health.

## Local by design

No account, build, paid service, package installation or server upload. The browser reads only the selected files. A dedicated worker performs bounded analysis on the device; no shell, test or dependency script is executed. There are no analytics, external assets, storage writes or service workers. The hosted page must load before use; for completely offline use, serve the repository locally.

The reader accepts supported UTF-8 text up to **256 KiB per file**, **16 MiB total**, and **1,800 source files**. Binary inputs, common vendor/build trees and invalid names are skipped. The UI rejects selections above 50,000 entries before content processing. The engine considers up to 10,000 input records and retains at most 250 findings, prioritizing higher severities. Reports disclose skipped files and omitted findings. Selecting a source subfolder reduces noise; Git history and archives are outside the scope.

### Run locally

Requires Node.js 22+ for the local server and unit tests. No npm dependencies.

```sh
npm start
# Open http://127.0.0.1:4173/
npm run check
npm test
```

`npm start -- 4180` chooses another port. The server binds to loopback and exposes only the application assets; never point a web server at the repository you want to inspect. Select it **from the app** instead. Browsers block ES module loading from `file://`, so use the local server or the hosted demo.

### Real browser QA

`tests/browser.py` starts the actual Node server, creates a temporary fictional repository and drives real directory and file pickers in Chromium. It exercises filtering, localization, detail navigation, both downloads, source and path redaction, storage isolation, absence of external requests and responsive widths from 320 to 1440 pixels. This is a browser test, not a physical phone certification.

```sh
python -m pip install playwright==1.56.0
python -m playwright install chromium
python tests/browser.py
# Optional: refresh the real screenshots in docs/
python tests/browser.py --screens
```

Set `REPOGUARD_CHROMIUM` to an existing Chromium/Chrome executable if preferred. The application itself requires none of these QA tools.

## Project map

- `src/engine.mjs`: bounded heuristic rules, manifest parsing, report construction and redacted exports.
- `src/intake.mjs`: picker preflight, path handling, UTF-8 checks and read budgets.
- `src/worker.mjs`: isolated browser analysis and exports; terminated on reset or replacement.
- `src/app.mjs`, `src/i18n.mjs`, `src/style.css`: bilingual, keyboard-accessible inspection interface.
- `assets/`: original SVG identity and exploded instrument diagram; `docs/`: actual browser screenshots.
- `tests/`: synthetic fixtures generated in code; no real user credentials or repositories.

MIT © Oncilla.
