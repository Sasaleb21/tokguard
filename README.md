# TokGuard — AI Token Diet & Secret Shield

Real-time workspace token weight monitor and local secret firewall for VS Code, Cursor, and Google Antigravity — 100% local, zero telemetry, zero native or WASM dependencies.

![TokGuard Token Diet](media/token-diet.png)
*Token Diet identifies heavy non-source Quota Killers (lockfiles, build artifacts, logs, large dumps) and excludes them across `.cursorignore`, `.aiignore`, and `.geminiignore` without overwriting your rules.*

![TokGuard Dashboard](media/dashboard.png)
*Real-time context weight tracking against a 200k token reference window, local `.env` and API key exposure detection, and live status bar alerts inside your IDE.*

---

## Install in 10 seconds

- **VS Code:** Install from the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=tokguard-labs.tokguard) or run:
  ```bash
  code --install-extension tokguard-labs.tokguard
  ```
- **Cursor / Google Antigravity (Open VSX):** Install from the [Open VSX Registry](https://open-vsx.org/extension/tokguard-labs/tokguard) (search `TokGuard` or `tokguard-labs.tokguard` in Extensions).
- **Manual `.vsix` install:** Download the latest package from [GitHub Releases](https://github.com/Sasaleb21/tokguard/releases/latest) and run `Extensions: Install from VSIX...`.

---

## How It Works

AI coding agents and MCP servers automatically index workspace files. Unmanaged lockfiles, compiled bundles, and `.env` files silently inflate context windows and risk exposing credentials to external LLMs.

- **Pure-TypeScript Token Estimator:** Fast linear-time estimator calibrated for source code, camelCase/snake_case identifiers, punctuation, and structured JSON/lockfiles — zero tiktoken native addons, zero WASM overhead. Files larger than 5 MB are sampled or flagged as heavy binaries without loading them into RAM.
- **Quota Killer Detection:** Flags files above 8,000 tokens as well as `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `*.min.js`, `*.min.css`, `*.map`, `*.log`, `dist/`, `build/`, `.next/`, `out/`, `coverage/`, and oversized `.csv`/`.sql`/`.json` files.
- **Local Secret Firewall:** Detects sensitive files (`.env`, `.env.*` excluding `.env.example`, `*.pem`, `*.key`, `id_rsa*`, `*credentials*.json`, `*serviceAccount*.json`, `secrets.*`) and inline secrets (AWS `AKIA...`, OpenAI/Anthropic `sk-...`, Stripe `sk_live_...`, GitHub `gh[pousr]_...`, Google `AIza...`, and private key headers). Watches `onDidSaveTextDocument` and `onDidCreateFiles` to warn you in real time if an unshielded secret appears.
- **Live Status Bar:** Displays active AI context weight and exposure state (`$(shield) 38.4k tok | Shielded`, `$(flame) 214.0k tok | Diet needed`, or `$(warning) 38.4k tok | 2 secrets exposed`).

### Commands

Open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`):

- `TokGuard: Open Dashboard` — Open the interactive Token Diet and Secret Firewall webview.
- `TokGuard: Scan Workspace Now` — Run an immediate local workspace scan.
- `TokGuard: Activate PRO License` — Validate and activate a Polar.sh PRO Lifetime license key.
- `TokGuard: Copy AI Diagnostic Telemetry Bundle` — Copy a strictly anonymized local diagnostic JSON snapshot to your clipboard (never uploaded).

### Managed Agent Ignore Files

TokGuard synchronizes `.cursorignore`, `.aiignore`, and `.geminiignore` using a delimited block so your existing custom ignore rules are always preserved untouched:

```text
# >>> TOKGUARD MANAGED SHIELD >>>
# Auto-managed by TokGuard. User rules outside this block are preserved.
.env
dist/
package-lock.json
# <<< TOKGUARD MANAGED SHIELD <<<
```

### Local Privacy Guarantees

- **100% Local Execution:** All workspace traversal, token estimation, and secret regex matching execute locally inside your IDE extension host.
- **Zero Telemetry:** No analytics, usage beacons, or file metadata are ever transmitted anywhere.
- **Zero Secret Storage:** Inline secret findings keep only `{ filePath, line, secretType }` in memory — matched secret values are never stored, logged, or displayed.
- **Anonymous Workspace Tracking:** Free-tier workspace counting hashes normalized paths locally with one-way SHA-256.
- **Single Optional Network Call:** The only outbound HTTP request occurs when you explicitly validate a Polar.sh PRO license key.

---

## Free vs PRO

| Capability | Free ($0 forever) | PRO Lifetime ($29 one-time) |
| --- | --- | --- |
| Real-time status bar token monitor | Included | Included |
| Full local workspace token & Quota Killer scan | Unlimited | Unlimited |
| Local `.env` & inline secret detection | Unlimited | Unlimited |
| Managed Secret Shield (`.cursorignore`, `.aiignore`, `.geminiignore`) | Up to 1 workspace | Unlimited workspaces |
| 1-Click Token Diet (auto-exclude all Quota Killers) | — | Included |
| Multi-project real-time secret firewall | 1 workspace | All workspaces |
| Lifetime updates (no subscription) | — | Included |

- **Official Website & Interactive Demo:** [https://sasaleb21.github.io/tokguard/](https://sasaleb21.github.io/tokguard/)
- **Unlock PRO Lifetime ($29 one-time via Polar.sh):** [https://buy.polar.sh/polar_cl_ASXiHBiyEUTPol55Zcqq00c0sWGUfqainZOmM1aMi2S](https://buy.polar.sh/polar_cl_ASXiHBiyEUTPol55Zcqq00c0sWGUfqainZOmM1aMi2S)

## License

This repository is **source-available** so every developer can independently inspect and audit TokGuard's 100% local scanning, ignore-file management, and zero-telemetry architecture. See [LICENSE.txt](LICENSE.txt) for full terms.

Copyright (c) 2026 TokGuard Labs. All rights reserved.
