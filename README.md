<div align="center">

<img src="./assets/banner.svg" alt="envguard banner" width="100%" />

<br /><br />

[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen?style=flat-square)](#)
[![Node.js >= 18.19](https://img.shields.io/badge/node-%3E%3D18.19-339933?style=flat-square&logo=node.js&logoColor=white)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](./LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange?style=flat-square)](#github-code-scanning-sarif)
[![Web UI](https://img.shields.io/badge/Web%20UI-built--in-38bdf8?style=flat-square)](#interactive-web-dashboard)
[![Author](https://img.shields.io/badge/by-cyberpsychodev-a855f7?style=flat-square)](https://github.com/cyberpsychodev)

**Zero-dependency CLI & Web UI for `.env` drift detection, secret leak scanning, schema validation, SARIF reporting, and TypeScript type generation — by [cyberpsychodev](https://github.com/cyberpsychodev).**

</div>

---

## Why envguard?

Most teams ship production outages or leaked credentials for three boring reasons:

1. Someone adds a new env var locally and forgets to update `.env.example` or production secrets (**drift**).
2. A secret key or database URI slips into source code and gets pushed (**leaks**).
3. `process.env.PORT` is typed as `string | undefined` everywhere (**no type safety**).

**`envguard`** solves all three in a single **zero-dependency** Node.js binary (~15 KB) with sub-5ms execution time.

---

## Features

- **Drift & Schema Validation (`envguard check`)** — Compares `.env` against `.env.example` and an optional `envguard.json` schema (`port`, `url`, `email`, `number`, `boolean`, `enum`, `json`, `minLength`, `pattern`). Flags missing keys, undocumented keys, duplicates, empty values, and leftover placeholders.
- **Secret Leak Scanner (`envguard scan`)** — **27 built-in rules** (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, Discord, Telegram, Hugging Face, Linear, PlanetScale, Mailgun, Azure, Vercel, Cloudflare, Supabase, PEM Private Keys, JWT, DB URIs, SendGrid, Twilio, npm, PyPI) **plus** Shannon entropy (`H(X) = -Σ pᵢ log₂ pᵢ`), `.gitignore`/`.envguardignore` support, and file/next-line/inline suppression.
- **Multi-Format Reporting (`text`, `json`, `sarif`, `html`)** — Native **SARIF 2.1.0** for GitHub Code Scanning plus self-contained Cyberpsychosis-styled **HTML Audit Reports**.
- **Environment Diff (`envguard diff A B`)** — Compares any two `.env` files with automatic secret redaction by default (`--reveal` optional).
- **Git Pre-Commit Guard (`envguard hook install`)** — Installs a zero-dependency `.git/hooks/pre-commit` guard that blocks commits containing secret leaks.
- **Live Watch & Benchmarks (`envguard watch`, `envguard bench`)** — Real-time file watcher and built-in throughput benchmark suite.
- **TypeScript Type Generation (`envguard types`)** — Generates `NodeJS.ProcessEnv` declarations (`env.d.ts`) with JSDoc comments, optionality, and literal union types for enums.
- **Safe Template Sync (`envguard sync`)** — Appends missing keys from `.env` into `.env.example` with automatic redaction (`STRIPE_SECRET_KEY=<YOUR_STRIPE_SECRET_KEY>`).
- **Git History Secret Scanner (`envguard scan --git-history`)** — Audits past commits for leaked secrets even if deleted in later commits.
- **Encrypted `.env` Vault (`envguard encrypt` / `envguard decrypt`)** — Zero-dependency AES-256-GCM + scrypt encryption so `.env.enc` can be committed safely.
- **Unused & Undeclared Key Detector (`envguard unused`)** — Finds dead `.env` keys never used in code and ghost keys referenced in code but missing from `.env.example`.
- **Monorepo Multi-`.env` Audit (`envguard check --monorepo`)** — Recursively audits all workspace `.env` files across `apps/*` and `packages/*`.
- **Custom Rules Engine (`envguard.json` → `customRules`)** — Define custom regex rules for internal tokens right in `envguard.json`.
- **Runtime Validator Codegen (`envguard codegen --target js|zod`)** — Generates zero-dependency `env.js` or Zod `env.schema.ts` startup validators.
- **GitHub Action (`action.yml`) & Score Badge (`envguard badge`)** — Drop `uses: cyberpsychodev/envguard@v1.3.1` into any CI workflow and generate dynamic SVG score badges.
- **Interactive Terminal TUI (`envguard tui`) & Glass Web HUD (`envguard ui`)** — Full keyboard-driven ANSI TUI and frosted-glass Cyberpsychosis Web Dashboard with 1-click `Write env.d.ts`, `Apply Safe Sync`, `Badge SVG`, `HTML Report`, and `SARIF 2.1`.
- **Zero Dependencies** — Built purely on Node.js standard library modules (`node:fs`, `node:path`, `node:util`, `node:http`, `node:crypto`).

---

## Interactive Web Dashboard

Launch the built-in zero-dependency dashboard for any repository:

```bash
envguard ui --port 4321
# or try the demo fixture:
npm run demo:ui
```

<p align="center">
  <img src="./assets/dashboard-preview.png" alt="envguard interactive web dashboard" width="100%" />
</p>

---

## Quick Start

Install directly from GitHub or the latest Release tarball:

```bash
# Install globally from GitHub
npm install -g github:cyberpsychodev/envguard

# Standalone Windows .exe (NO Node.js required!)
# Download envguard-v1.3.2-win-x64.exe or envguard-setup-v1.3.2-win-x64.exe from Releases

# Install globally from GitHub Packages
npm install -g @cyberpsychodev/envguard --registry=https://npm.pkg.github.com

# Or install directly from the v1.3.2 release tarball
npm install -g https://github.com/cyberpsychodev/envguard/releases/download/v1.3.2/cyberpsychodev-envguard-1.3.2.tgz

# 1. Launch the interactive Web UI dashboard
envguard ui --port 4321

# 2. Generate a starter schema from your .env.example
envguard init

# 3. Validate .env against .env.example & envguard.json
envguard check --strict

# 4. Scan repository for hardcoded secrets
envguard scan

# 5. Generate TypeScript declarations (env.d.ts)
envguard types --out src/env.d.ts

# 6. Safely sync new keys from .env to .env.example (auto-redacted)
envguard sync --dry-run
```

Try the included demo fixture right away:

```bash
npm test
npm run demo:scan
npm run demo:types
```

---

## Example Output

### `envguard scan`

```text
envguard scan
  Scanned 3 file(s) in 2.4ms

  CRITICAL Database Connection URI with Credentials [EG011]
           src/config.js:10:19  match: post************mo
           Fix: Move database credentials to DATABASE_URL in .env and rotate the database password.
  HIGH     High-Entropy Secret Assignment (webhookSecret) [EG100] (H=4.94 bits/char)
           src/config.js:11:3  match: k9X2************9a
           Fix: Move this high-entropy credential to environment variables and rotate it if already committed.

  ✖ Found 2 potential secret leak(s).
```

### `envguard types --stdout`

```ts
declare namespace NodeJS {
  interface ProcessEnv {
    /** Runtime environment */
    readonly NODE_ENV: "development" | "test" | "staging" | "production";
    /** HTTP server port — Format: port */
    readonly PORT: string;
    /** Public API base URL — Format: url */
    readonly API_BASE_URL: string;
    /** Primary Postgres connection URI — Format: url — Secret value */
    readonly DATABASE_URL: string;
    /** Expose Prometheus /metrics endpoint — Format: boolean */
    readonly ENABLE_METRICS?: 'true' | 'false' | '1' | '0';
  }
}
```

---

## Schema Reference (`envguard.json`)

```json
{
  "variables": {
    "NODE_ENV": {
      "type": "enum",
      "values": ["development", "test", "staging", "production"],
      "required": true,
      "description": "Runtime environment"
    },
    "PORT": {
      "type": "port",
      "required": true
    },
    "API_BASE_URL": {
      "type": "url",
      "required": true
    },
    "JWT_SECRET": {
      "type": "string",
      "required": true,
      "minLength": 32,
      "secret": true
    },
    "ENABLE_METRICS": {
      "type": "boolean",
      "required": false,
      "default": "false"
    }
  }
}
```

Supported types: `string`, `number`, `port`, `boolean`, `url`, `email`, `enum`, `json`.

---

## GitHub Code Scanning (SARIF) & Marketplace Action

Use `envguard` directly in any GitHub Actions workflow:

```yaml
- name: Run envguard secret scan
  uses: cyberpsychodev/envguard@v1.3.2
  with:
    command: scan
    format: sarif
    sarif-output: envguard.sarif

- name: Upload SARIF to GitHub Security
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: envguard.sarif
```

### Inline Suppression

To intentionally ignore a known safe test value on a single line, append `envguard-ignore`:

```js
const fixtureKey = "example-value"; // envguard-ignore
```

---

## Programmatic API

`envguard` can also be imported directly in Node.js scripts or custom CI checks:

```js
import { checkEnv, scanDirectory, generateTypes } from 'envguard';

const check = checkEnv({ cwd: process.cwd(), strict: true });
const scan = scanDirectory(process.cwd());
const types = generateTypes({ cwd: process.cwd() });
```

---

## Architecture

```text
envguard/
├── bin/envguard.js      # Zero-dependency CLI (node:util parseArgs)
├── src/
│   ├── parser.js        # Line-aware .env parser (multiline, quotes, duplicates)
│   ├── entropy.js       # Shannon entropy + false-positive heuristics + redaction
│   ├── scanner.js       # 16+ secret signatures + recursive walker
│   ├── validator.js     # Drift detector + typed schema validator
│   ├── typegen.js       # TypeScript NodeJS.ProcessEnv generator
│   ├── sync.js          # Safe redacted .env -> .env.example synchronizer
│   ├── ui.js            # Zero-dependency local HTTP server & web dashboard
│   └── reporters.js     # ANSI terminal, JSON, and SARIF 2.1.0 reporters
├── assets/              # Repository hero banner & live dashboard screenshots
├── test/                # Native node:test unit & CLI integration suite
└── examples/demo-app/   # Ready-to-run demo fixture
```

---

## License

MIT © 2026 [cyberpsychodev](https://github.com/cyberpsychodev)
