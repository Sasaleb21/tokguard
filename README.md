# TokGuard — AI Token Diet & Secret Shield

**Stop burning AI quotas and leaking `.env` secrets.**

TokGuard is a 100% local IDE extension for **Google Antigravity**, **Cursor**, and **VS Code** that monitors your workspace token weight in real time, eliminates AI quota killers in one click, and protects sensitive credentials across `.cursorignore`, `.aiignore`, and `.geminiignore`.

Zero cloud. Zero API fees. Zero native binaries or WASM dependencies.

- **Official Website & Live Demo**: [https://sasaleb21.github.io/tokguard/](https://sasaleb21.github.io/tokguard/)
- **Source & Issue Tracker**: [https://github.com/Sasaleb21/tokguard](https://github.com/Sasaleb21/tokguard)
- **PRO Lifetime License ($29 one-time)**: [https://buy.polar.sh/polar_cl_ASXiHBiyEUTPol55Zcqq00c0sWGUfqainZOmM1aMi2S](https://buy.polar.sh/polar_cl_ASXiHBiyEUTPol55Zcqq00c0sWGUfqainZOmM1aMi2S)

---

## Why TokGuard?

AI coding agents and MCP servers automatically index files across your workspace. Left unchecked:

- Lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`), compiled bundles (`dist/`, `build/`, `.next/`, `coverage/`), source maps, logs, and large data dumps silently consume hundreds of thousands of context tokens.
- Sensitive files (`.env`, `*.pem`, `*.key`, `id_rsa*`, `*credentials*.json`, `*serviceAccount*.json`, `secrets.*`) and hardcoded API keys can be exposed to external model contexts.

TokGuard gives you instant visibility in your status bar and enforces clean, non-destructive ignore shields without ever overwriting your existing ignore rules.

---

## Core Capabilities

### 1. Real-Time Token Weight Monitor
- Live status bar indicator displaying active AI token weight, context window pressure (against a 200k token reference), and secret exposure alerts.
- Fast, pure-TypeScript token estimator calibrated for source code, camelCase/snake_case identifiers, punctuation, and JSON/lockfile structures.
- Ranks your Top 15 Quota Killers so you know exactly which files bloat your AI context.

### 2. Local Secret Firewall
- Scans locally for exposed sensitive files (`.env`, `.env.*` excluding `.env.example`, `*.pem`, `*.key`, `id_rsa*`, `*credentials*.json`, `*serviceAccount*.json`, `secrets.*`).
- Detects inline credentials in source code: AWS Access Keys, OpenAI / Anthropic keys, Stripe Live keys, GitHub tokens, Google API keys, and Private Key headers.
- Watches file saves and creations in real time to alert you immediately if an unshielded secret appears.
- Secret values are **never** stored, logged, or transmitted.

### 3. Managed Agent Ignore Optimizer
- Synchronizes `.cursorignore`, `.aiignore`, and `.geminiignore` using a clearly delimited block:
  ```text
  # >>> TOKGUARD MANAGED SHIELD >>>
  ...
  # <<< TOKGUARD MANAGED SHIELD <<<
  ```
- Existing user-authored ignore rules outside the managed block are always preserved untouched.

---

## Free vs. PRO Lifetime ($29)

| Feature | Free ($0 forever) | PRO Lifetime ($29 one-time) |
| --- | --- | --- |
| Real-time status bar token monitor | Included | Included |
| Full local workspace token & Quota Killer scan | Unlimited | Unlimited |
| Local secret & `.env` exposure detection | Unlimited | Unlimited |
| Managed Secret Shield (`.cursorignore`, `.aiignore`, `.geminiignore`) | Up to 1 workspace | Unlimited workspaces |
| 1-Click Token Diet (auto-exclude all Quota Killers) | — | Included |
| Full multi-project real-time secret firewall | 1 workspace | All workspaces |
| Lifetime updates & instant Polar.sh key activation | — | Included |

**[Unlock TokGuard PRO Lifetime ($29 one-time) on Polar.sh](https://buy.polar.sh/polar_cl_ASXiHBiyEUTPol55Zcqq00c0sWGUfqainZOmM1aMi2S)**

No recurring subscription. Payments and VAT are handled securely by Polar.sh. After checkout, paste your license key inside the TokGuard Dashboard or run `TokGuard: Activate PRO License`.

---

## Commands

Open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`):

- `TokGuard: Open Dashboard` — Open the interactive Token Diet & Secret Firewall dashboard.
- `TokGuard: Scan Workspace Now` — Run an immediate full local workspace scan.
- `TokGuard: Activate PRO License` — Validate and activate a Polar.sh PRO Lifetime license key.
- `TokGuard: Copy AI Diagnostic Telemetry Bundle` — Copy an anonymized diagnostic JSON bundle to your clipboard.

---

## Privacy & Architecture

- **100% Local Execution**: Workspace traversal, token estimation, and secret pattern matching run strictly inside your local IDE extension host.
- **Zero Secret Storage**: Inline secret findings record only `{ filePath, line, secretType }` — never the matched credential.
- **Anonymous Project Hashing**: Free-tier workspace counting uses one-way SHA-256 hashes of normalized workspace paths.
- **Minimal Network Footprint**: The only outbound request is an explicit Polar.sh license validation call when you activate a PRO key.

---

Copyright (c) 2026 TokGuard Labs. All rights reserved.
