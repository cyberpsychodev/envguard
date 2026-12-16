/**
 * Zero-dependency local Web UI dashboard for envguard (`envguard ui`).
 * Minimal Glassmorphic "Cyberpsychosis" HUD — powered purely by Node's built-in `node:http`.
 * Crafted by cyberpsychodev.
 */

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { checkEnv } from './validator.js';
import { scanDirectory, SECRET_RULES, loadCustomRules } from './scanner.js';
import { generateTypes } from './typegen.js';
import { syncExample } from './sync.js';
import { formatScanSarif, formatScanHtml } from './reporters.js';
import { generateScoreBadge } from './badge.js';
import { writeBaseline } from './baseline.js';
import { redactSecret } from './entropy.js';

/**
 * Extract redacted ±2 line code context around a finding for the UI preview drawer.
 * @param {string} rootDir
 * @param {import('./scanner.js').ScanFinding} finding
 */
function readRedactedContext(rootDir, finding) {
  try {
    const abs = path.resolve(rootDir, finding.file);
    const lines = fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n').split('\n');
    const start = Math.max(0, finding.line - 3);
    const end = Math.min(lines.length, finding.line + 2);
    return lines.slice(start, end).map((txt, idx) => {
      const lineNum = start + idx + 1;
      // Redact long quoted/secret tokens on the flagged line so raw secrets never hit the browser
      const safeTxt =
        lineNum === finding.line
          ? txt.replace(/(['"`])[^'"`]{12,}\1/g, (_, q) => `${q}${finding.redactedMatch}${q}`)
          : txt;
      return { line: lineNum, text: safeTxt, active: lineNum === finding.line };
    });
  } catch {
    return [];
  }
}

/**
 * Compute an overall 0-100 security & hygiene score from check + scan results.
 * @param {ReturnType<typeof checkEnv>} check
 * @param {ReturnType<typeof scanDirectory>} scan
 */
export function computeSecurityScore(check, scan) {
  let score = 100;
  for (const f of scan.findings) {
    if (f.severity === 'critical') score -= 25;
    else if (f.severity === 'high') score -= 15;
    else score -= 8;
  }
  for (const issue of check.issues) {
    if (issue.code === 'ENV_MISSING') score -= 10;
    else if (issue.severity === 'error') score -= 8;
    else score -= 3;
  }
  return Math.max(0, Math.min(100, score));
}

/**
 * Build a complete live JSON report for the UI dashboard.
 * @param {{ cwd: string, envFile?: string, exampleFile?: string, schemaFile?: string, version?: string }} options
 */
export function buildDashboardReport(options) {
  const cwd = options.cwd;
  const check = checkEnv({
    cwd,
    envFile: options.envFile,
    exampleFile: options.exampleFile,
    schemaFile: options.schemaFile,
  });
  const scan = scanDirectory(cwd, { baseline: true });
  scan.findings = scan.findings.map((f) => ({
    ...f,
    context: readRedactedContext(cwd, f),
  }));
  const types = generateTypes({
    cwd,
    exampleFile: options.exampleFile,
    schemaFile: options.schemaFile,
  });

  let syncPreview = { available: false, added: [], content: '' };
  try {
    const syncRes = syncExample({
      cwd,
      envFile: options.envFile,
      exampleFile: options.exampleFile,
      dryRun: true,
    });
    syncPreview = {
      available: true,
      added: syncRes.added,
      content: syncRes.content,
    };
  } catch {
    // .env may not exist in target directory
  }

  const score = computeSecurityScore(check, scan);
  const customRules = loadCustomRules(cwd, options.schemaFile);
  const rules = [...SECRET_RULES, ...customRules].map((r) => ({
    id: r.id,
    name: r.name,
    severity: r.severity,
    remediation: r.remediation,
  }));
  rules.push({
    id: 'EG100',
    name: 'Generic High-Entropy Secret Assignment (Shannon H >= 4.0)',
    severity: 'high',
    remediation: 'Move high-entropy credentials to environment variables and rotate if committed.',
  });

  return {
    meta: {
      projectName: path.basename(cwd),
      cwd,
      version: options.version || '1.3.2',
      author: 'cyberpsychodev',
      edition: 'CYBERPSYCHOSIS',
      generatedAt: new Date().toISOString(),
    },
    score,
    check,
    scan,
    types,
    syncPreview,
    rules,
  };
}

/**
 * Render the minimal glassmorphic Cyberpsychosis HUD dashboard.
 */
function renderDashboardHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>envguard // CYBERPSYCHOSIS SEC-HUD</title>
  <style>
    :root {
      --bg: #03050a;
      --glass: rgba(12, 17, 30, 0.56);
      --glass-strong: rgba(15, 22, 38, 0.72);
      --glass-hover: rgba(22, 31, 52, 0.68);
      --edge: rgba(255, 255, 255, 0.085);
      --edge-hi: rgba(255, 255, 255, 0.18);
      --cyan: #00f0ff;
      --crimson: #ff2a6d;
      --violet: #a78bfa;
      --emerald: #05ffa1;
      --amber: #facc15;
      --text: #edf2f7;
      --muted: #7f8ea3;
      --mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    html, body {
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      min-height: 100vh;
      overflow-x: hidden;
      -webkit-font-smoothing: antialiased;
    }

    /* Ambient glass backdrop orbs & tactical micro-grid */
    .ambient {
      position: fixed;
      inset: 0;
      z-index: 0;
      pointer-events: none;
      overflow: hidden;
    }

    .ambient::before {
      content: "";
      position: absolute;
      inset: 0;
      background-image:
        linear-gradient(rgba(255,255,255,0.025) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255,255,255,0.025) 1px, transparent 1px);
      background-size: 44px 44px;
      mask-image: radial-gradient(ellipse 80% 70% at 50% 20%, #000 35%, transparent 100%);
    }

    .orb {
      position: absolute;
      border-radius: 50%;
      filter: blur(110px);
      opacity: 0.24;
    }
    .orb-1 { width: 520px; height: 520px; top: -180px; left: -120px; background: var(--cyan); }
    .orb-2 { width: 460px; height: 460px; top: -140px; right: -100px; background: var(--crimson); opacity: 0.19; }
    .orb-3 { width: 420px; height: 420px; bottom: -180px; left: 40%; background: var(--violet); opacity: 0.14; }

    .shell {
      position: relative;
      z-index: 1;
      max-width: 1220px;
      margin: 0 auto;
      padding: 22px 24px 56px;
    }

    /* Glass surface primitive */
    .glass {
      background: var(--glass);
      backdrop-filter: blur(22px) saturate(155%);
      -webkit-backdrop-filter: blur(22px) saturate(155%);
      border: 1px solid var(--edge);
      box-shadow:
        inset 0 1px 0 rgba(255, 255, 255, 0.08),
        0 18px 40px -20px rgba(0, 0, 0, 0.85);
      border-radius: 20px;
    }

    /* Minimal HUD Top Bar */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
      padding: 14px 20px;
      margin-bottom: 20px;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 14px;
    }

    .emblem {
      width: 40px;
      height: 40px;
      border-radius: 13px;
      background: linear-gradient(135deg, rgba(0, 240, 255, 0.18), rgba(255, 42, 109, 0.18));
      border: 1px solid rgba(0, 240, 255, 0.35);
      display: grid;
      place-items: center;
      box-shadow: 0 0 24px rgba(0, 240, 255, 0.16);
    }

    .brand-title {
      font-size: 19px;
      font-weight: 800;
      letter-spacing: -0.03em;
      display: flex;
      align-items: center;
      gap: 10px;
      position: relative;
    }

    .glitch-text {
      position: relative;
      display: inline-block;
      transition: text-shadow 0.2s ease;
    }
    .glitch-text:hover {
      text-shadow: -1.5px 0 var(--crimson), 1.5px 0 var(--cyan);
    }

    .tag {
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      padding: 3px 9px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.04);
      border: 1px solid var(--edge-hi);
      color: var(--cyan);
    }

    .tag.psy {
      color: var(--crimson);
      border-color: rgba(255, 42, 109, 0.35);
      background: rgba(255, 42, 109, 0.09);
    }

    .brand-sub {
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--muted);
      margin-top: 2px;
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .pulse-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--emerald);
      box-shadow: 0 0 10px var(--emerald);
      display: inline-block;
    }

    .top-actions {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .search-wrap {
      position: relative;
      display: flex;
      align-items: center;
    }

    .search-input {
      width: 220px;
      padding: 8px 36px 8px 13px;
      border-radius: 12px;
      border: 1px solid var(--edge);
      background: rgba(4, 7, 14, 0.65);
      color: var(--text);
      font-family: var(--mono);
      font-size: 12px;
      outline: none;
      transition: border-color 0.18s ease, width 0.2s ease;
    }
    .search-input:focus {
      border-color: rgba(0, 240, 255, 0.5);
      width: 260px;
    }
    .search-kbd {
      position: absolute;
      right: 9px;
      font-family: var(--mono);
      font-size: 10px;
      color: var(--muted);
      border: 1px solid var(--edge);
      border-radius: 5px;
      padding: 1px 5px;
      pointer-events: none;
    }

    button {
      font-family: var(--sans);
      font-size: 12.5px;
      font-weight: 600;
      padding: 8px 14px;
      border-radius: 12px;
      border: 1px solid var(--edge);
      background: rgba(255, 255, 255, 0.04);
      color: var(--text);
      cursor: pointer;
      transition: all 0.16s ease;
    }
    button:hover {
      background: rgba(255, 255, 255, 0.085);
      border-color: var(--edge-hi);
      transform: translateY(-1px);
    }
    button.accent {
      background: linear-gradient(135deg, rgba(0, 240, 255, 0.2), rgba(5, 255, 161, 0.18));
      border-color: rgba(0, 240, 255, 0.45);
      color: #e6ffff;
      box-shadow: 0 0 20px rgba(0, 240, 255, 0.12);
    }
    button.accent:hover {
      box-shadow: 0 0 28px rgba(0, 240, 255, 0.24);
    }

    /* Minimal Glass KPI Bento */
    .bento {
      display: grid;
      grid-template-columns: 1.55fr repeat(3, 1fr);
      gap: 14px;
      margin-bottom: 20px;
    }
    @media (max-width: 940px) {
      .bento { grid-template-columns: 1fr 1fr; }
    }

    .kpi {
      padding: 18px 20px;
      position: relative;
      overflow: hidden;
    }

    .kpi-score {
      display: flex;
      align-items: center;
      gap: 18px;
    }

    .gauge {
      position: relative;
      width: 78px;
      height: 78px;
      flex-shrink: 0;
    }
    .gauge svg { width: 78px; height: 78px; transform: rotate(-90deg); }
    .gauge-num {
      position: absolute;
      inset: 0;
      display: grid;
      place-items: center;
      font-family: var(--mono);
      font-size: 21px;
      font-weight: 800;
    }

    .kpi-eyebrow {
      font-family: var(--mono);
      font-size: 10.5px;
      text-transform: uppercase;
      letter-spacing: 0.12em;
      color: var(--muted);
      margin-bottom: 6px;
    }

    .kpi-big {
      font-family: var(--mono);
      font-size: 30px;
      font-weight: 800;
      letter-spacing: -0.03em;
      line-height: 1.1;
    }

    .kpi-foot {
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--muted);
      margin-top: 6px;
    }

    .tier-badge {
      display: inline-block;
      margin-top: 2px;
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.04em;
    }

    /* Segmented Glass Navigation */
    .nav-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 16px;
    }

    .tabs {
      display: inline-flex;
      gap: 4px;
      padding: 5px;
      border-radius: 15px;
      background: rgba(10, 15, 27, 0.65);
      border: 1px solid var(--edge);
      backdrop-filter: blur(16px);
    }

    .tab {
      background: transparent;
      border: 1px solid transparent;
      color: var(--muted);
      padding: 7px 14px;
      border-radius: 10px;
      font-size: 12.5px;
      font-weight: 600;
    }
    .tab:hover { transform: none; color: var(--text); background: rgba(255,255,255,0.04); }
    .tab.active {
      background: rgba(0, 240, 255, 0.12);
      border-color: rgba(0, 240, 255, 0.32);
      color: var(--cyan);
    }

    .tab-count {
      font-family: var(--mono);
      font-size: 10.5px;
      margin-left: 6px;
      padding: 1px 6px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.07);
      color: inherit;
    }

    .filters { display: flex; gap: 6px; }
    .chip {
      font-family: var(--mono);
      font-size: 11px;
      padding: 6px 12px;
      border-radius: 999px;
      background: rgba(255,255,255,0.03);
      color: var(--muted);
    }
    .chip.active {
      background: rgba(255, 42, 109, 0.14);
      border-color: rgba(255, 42, 109, 0.42);
      color: #ff6b9d;
    }

    /* Panels */
    .panel { display: none; padding: 20px 22px; }
    .panel.active { display: block; }

    .panel-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 16px;
      gap: 12px;
      flex-wrap: wrap;
    }
    .panel-title {
      font-size: 14px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }

    .list { display: flex; flex-direction: column; gap: 11px; }

    .item {
      border-radius: 15px;
      padding: 16px 18px;
      background: rgba(6, 10, 19, 0.62);
      border: 1px solid var(--edge);
      display: grid;
      grid-template-columns: auto 1fr auto;
      gap: 15px;
      align-items: start;
      transition: border-color 0.16s ease, background 0.16s ease;
    }
    .item:hover {
      border-color: var(--edge-hi);
      background: rgba(12, 18, 34, 0.72);
    }

    .sev {
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 800;
      padding: 4px 9px;
      border-radius: 7px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
    }
    .sev-critical, .sev-error {
      background: rgba(255, 42, 109, 0.16);
      color: #ff5c8d;
      border: 1px solid rgba(255, 42, 109, 0.4);
    }
    .sev-high {
      background: rgba(167, 139, 250, 0.16);
      color: #c4b5fd;
      border: 1px solid rgba(167, 139, 250, 0.4);
    }
    .sev-medium, .sev-warning {
      background: rgba(250, 204, 21, 0.14);
      color: #fde047;
      border: 1px solid rgba(250, 204, 21, 0.36);
    }

    .item-title {
      font-size: 14px;
      font-weight: 700;
      margin-bottom: 4px;
    }
    .item-loc {
      font-family: var(--mono);
      font-size: 12px;
      color: var(--cyan);
      margin-bottom: 6px;
    }
    .item-desc {
      font-size: 12.5px;
      color: var(--muted);
      line-height: 1.5;
    }

    .item-right {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 8px;
      min-width: 132px;
    }

    .meter-track {
      width: 120px;
      height: 5px;
      border-radius: 999px;
      background: rgba(255,255,255,0.08);
      overflow: hidden;
    }
    .meter-fill {
      height: 100%;
      background: linear-gradient(90deg, var(--cyan), var(--crimson));
    }

    .mini-btn {
      font-family: var(--mono);
      font-size: 10.5px;
      padding: 4px 9px;
      border-radius: 8px;
      color: var(--muted);
    }

    /* Code & Diff Surfaces */
    pre.code {
      font-family: var(--mono);
      font-size: 12.5px;
      line-height: 1.7;
      padding: 18px 20px;
      border-radius: 14px;
      background: rgba(3, 6, 13, 0.78);
      border: 1px solid var(--edge);
      overflow-x: auto;
      color: #cbd5e1;
    }
    .tok-kw { color: #ff5c8d; }
    .tok-type { color: #00f0ff; }
    .tok-str { color: #05ffa1; }
    .tok-com { color: #64748b; font-style: italic; }
    .diff-add { color: #05ffa1; }
    .diff-com { color: #64748b; }

    .rules-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
      gap: 10px;
    }
    .rule-card {
      padding: 13px 15px;
      border-radius: 13px;
      background: rgba(6, 10, 19, 0.58);
      border: 1px solid var(--edge);
    }

    .empty {
      text-align: center;
      padding: 44px 20px;
      font-family: var(--mono);
      font-size: 13px;
      color: var(--emerald);
    }

    footer {
      margin-top: 22px;
      padding: 14px 20px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--muted);
    }
    footer a {
      color: var(--cyan);
      text-decoration: none;
      font-weight: 700;
    }
    footer a:hover { text-decoration: underline; }

    .toast {
      position: fixed;
      bottom: 22px;
      right: 22px;
      z-index: 20;
      padding: 10px 16px;
      border-radius: 12px;
      background: rgba(8, 13, 24, 0.88);
      backdrop-filter: blur(18px);
      border: 1px solid rgba(0, 240, 255, 0.4);
      color: var(--cyan);
      font-family: var(--mono);
      font-size: 12px;
      box-shadow: 0 12px 30px rgba(0, 0, 0, 0.6);
      opacity: 0;
      transform: translateY(10px);
      transition: all 0.2s ease;
      pointer-events: none;
    }
    .toast.show { opacity: 1; transform: translateY(0); }
  </style>
</head>
<body>
  <div class="ambient">
    <div class="orb orb-1"></div>
    <div class="orb orb-2"></div>
    <div class="orb orb-3"></div>
  </div>

  <div class="shell">
    <header class="glass topbar">
      <div class="brand">
        <div class="emblem">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#00f0ff" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="m9 12 2 2 4-4" stroke="#05ffa1"/>
          </svg>
        </div>
        <div>
          <div class="brand-title">
            <span class="glitch-text">envguard</span>
            <span class="tag" id="versionTag">v1.2.0</span>
            <span class="tag psy">CYBERPSYCHOSIS</span>
          </div>
          <div class="brand-sub">
            <span class="pulse-dot"></span>
            <span id="workspaceLabel">Initializing telemetry...</span>
          </div>
        </div>
      </div>

      <div class="top-actions">
        <div class="search-wrap">
          <input class="search-input" id="searchInput" type="text" placeholder="Filter leaks, keys, rules..." />
          <span class="search-kbd">/</span>
        </div>
        <button id="badgeBtn">Badge SVG</button>
        <button id="htmlBtn">HTML Report</button>
        <button id="sarifBtn">SARIF 2.1</button>
        <button class="accent" id="rescanBtn">↻ Rescan</button>
      </div>
    </header>

    <section class="bento">
      <div class="glass kpi kpi-score">
        <div class="gauge">
          <svg viewBox="0 0 84 84">
            <circle cx="42" cy="42" r="34" fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="6.5" />
            <circle id="scoreArc" cx="42" cy="42" r="34" fill="none" stroke="#05ffa1" stroke-width="6.5"
              stroke-linecap="round" stroke-dasharray="213.6" stroke-dashoffset="213.6" />
          </svg>
          <div class="gauge-num" id="scoreNum">--</div>
        </div>
        <div>
          <div class="kpi-eyebrow">Neural Security Index</div>
          <div class="tier-badge" id="scoreTier">CALIBRATING</div>
          <div class="kpi-foot" id="latencyLabel">--</div>
        </div>
      </div>

      <div class="glass kpi">
        <div class="kpi-eyebrow">Secret Radar</div>
        <div class="kpi-big" id="leaksNum">--</div>
        <div class="kpi-foot" id="filesLabel">-- files scanned</div>
      </div>

      <div class="glass kpi">
        <div class="kpi-eyebrow">Env Drift &amp; Schema</div>
        <div class="kpi-big" id="driftNum">--</div>
        <div class="kpi-foot" id="keysLabel">-- keys audited</div>
      </div>

      <div class="glass kpi">
        <div class="kpi-eyebrow">Typed Env Keys</div>
        <div class="kpi-big" id="typesNum">--</div>
        <div class="kpi-foot" id="sourcesLabel">env.d.ts ready</div>
      </div>
    </section>

    <div class="nav-row">
      <nav class="tabs" role="tablist">
        <button class="tab active" data-tab="radar">Secret Radar<span class="tab-count" id="cntRadar">0</span></button>
        <button class="tab" data-tab="drift">Env Drift<span class="tab-count" id="cntDrift">0</span></button>
        <button class="tab" data-tab="types">env.d.ts<span class="tab-count" id="cntTypes">0</span></button>
        <button class="tab" data-tab="sync">Safe Sync</button>
        <button class="tab" data-tab="rules">Rules Arsenal<span class="tab-count" id="cntRules">0</span></button>
      </nav>

      <div class="filters" id="sevFilters">
        <button class="chip active" data-sev="all">ALL</button>
        <button class="chip" data-sev="critical">CRITICAL</button>
        <button class="chip" data-sev="high">HIGH</button>
        <button class="chip" data-sev="medium">MEDIUM</button>
      </div>
    </div>

    <section id="panel-radar" class="glass panel active">
      <div class="panel-head">
        <div class="panel-title">Active Secret Leak Telemetry <span class="tag" id="sseTag" style="margin-left:8px;color:var(--emerald);border-color:rgba(5,255,161,0.35)">SSE LIVE</span></div>
        <div style="display:flex;gap:8px;align-items:center">
          <span class="tag" id="entropyNote">Shannon Entropy + 26 Signatures</span>
          <button id="baselineBtn" class="mini-btn">Save Baseline</button>
        </div>
      </div>
      <div id="sevBar" style="display:flex;height:5px;border-radius:999px;overflow:hidden;background:rgba(255,255,255,0.06);margin-bottom:14px;"></div>
      <div class="list" id="radarList"></div>
    </section>

    <section id="panel-drift" class="glass panel">
      <div class="panel-head">
        <div class="panel-title">.env Drift &amp; Typed Schema Audit</div>
        <span class="tag" id="schemaTag">Schema</span>
      </div>
      <div class="list" id="driftList"></div>
    </section>

    <section id="panel-types" class="glass panel">
      <div class="panel-head">
        <div class="panel-title">Generated TypeScript Declarations (NodeJS.ProcessEnv)</div>
        <div style="display:flex;gap:8px">
          <button id="copyTypesBtn">Copy env.d.ts</button>
          <button id="writeTypesBtn">Write to Disk</button>
          <button class="accent" id="downloadTypesBtn">Download .d.ts</button>
        </div>
      </div>
      <pre class="code" id="typesCode"></pre>
    </section>

    <section id="panel-sync" class="glass panel">
      <div class="panel-head">
        <div class="panel-title">Safe Redacted .env → .env.example Diff Preview</div>
        <div style="display:flex;gap:8px;align-items:center">
          <span class="tag" id="syncTag">Dry-run</span>
          <button class="accent" id="applySyncBtn">Apply Safe Sync</button>
        </div>
      </div>
      <pre class="code" id="syncCode"></pre>
    </section>

    <section id="panel-rules" class="glass panel">
      <div class="panel-head">
        <div class="panel-title">Built-in Detection Arsenal</div>
        <span class="tag">Zero-Dependency Engine</span>
      </div>
      <div class="rules-grid" id="rulesGrid"></div>
    </section>

    <footer class="glass">
      <span>ENVGUARD // ZERO-DEPENDENCY SECURITY HUD · 0 DEPS · SARIF 2.1.0</span>
      <span>CYBERPSYCHOSIS SIGNATURE · <a href="https://github.com/cyberpsychodev" target="_blank" rel="noreferrer">cyberpsychodev</a></span>
    </footer>
  </div>

  <div class="toast" id="toast"></div>

  <script>
    let report = null;
    let sevFilter = 'all';
    let query = '';

    function toast(msg) {
      const el = document.getElementById('toast');
      el.textContent = msg;
      el.classList.add('show');
      setTimeout(() => el.classList.remove('show'), 2200);
    }

    function esc(s) {
      return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    function highlightTs(code) {
      return esc(code)
        .replace(/(\\/\\*[\\s\\S]*?\\*\\/)/g, '<span class="tok-com">$1</span>')
        .replace(/\\b(declare|namespace|interface|readonly)\\b/g, '<span class="tok-kw">$1</span>')
        .replace(/\\b(string|NodeJS|ProcessEnv)\\b/g, '<span class="tok-type">$1</span>')
        .replace(/(&quot;[^&]*?&quot;|'[^']*?')/g, '<span class="tok-str">$1</span>');
    }

    function renderRadar() {
      const box = document.getElementById('radarList');
      const items = (report?.scan?.findings || []).filter((f) => {
        if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
        if (!query) return true;
        const hay = (f.ruleName + ' ' + f.file + ' ' + f.ruleId + ' ' + f.remediation).toLowerCase();
        return hay.includes(query);
      });

      if (items.length === 0) {
        box.innerHTML = '<div class="empty">✔ ZERO SECRET LEAKS DETECTED FOR CURRENT FILTER</div>';
        return;
      }

      box.innerHTML = items.map((f) => {
        const meter = f.entropy !== null
          ? '<div style="font-family:var(--mono);font-size:11px;color:#cbd5e1">H = ' + f.entropy + ' bits/ch</div>' +
            '<div class="meter-track"><div class="meter-fill" style="width:' + Math.min(100, (f.entropy / 6) * 100) + '%"></div></div>'
          : '<span class="tag">' + esc(f.ruleId) + '</span>';

        const ctxHtml = Array.isArray(f.context) && f.context.length > 0
          ? '<pre class="code" style="margin-top:8px;padding:8px 10px;font-size:11px;line-height:1.45">' +
            f.context.map((c) => (c.active ? '<span style="color:#ff5c8d">▸ ' : '<span style="color:#64748b">  ') + String(c.line).padStart(3, ' ') + ' │ ' + esc(c.text) + '</span>').join('\\n') +
            '</pre>'
          : '';

        return (
          '<div class="item">' +
            '<span class="sev sev-' + f.severity + '">' + f.severity + '</span>' +
            '<div>' +
              '<div class="item-title">' + esc(f.ruleName) + '</div>' +
              '<div class="item-loc">' + esc(f.file) + ':' + f.line + ':' + f.column + ' &nbsp;·&nbsp; ' + esc(f.redactedMatch) + '</div>' +
              '<div class="item-desc">' + esc(f.remediation) + '</div>' +
              ctxHtml +
            '</div>' +
            '<div class="item-right">' +
              meter +
              '<button class="mini-btn" data-copy-ignore="true">Copy ignore tag</button>' +
            '</div>' +
          '</div>'
        );
      }).join('');

      box.querySelectorAll('[data-copy-ignore]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          await navigator.clipboard.writeText('// envguard-ignore');
          toast('Copied "// envguard-ignore"');
        });
      });
    }

    function renderDrift() {
      const box = document.getElementById('driftList');
      const items = (report?.check?.issues || []).filter((i) => {
        if (!query) return true;
        return (i.key + ' ' + i.code + ' ' + i.message).toLowerCase().includes(query);
      });

      if (items.length === 0) {
        box.innerHTML = '<div class="empty">✔ ZERO .ENV DRIFT OR SCHEMA VIOLATIONS</div>';
        return;
      }

      box.innerHTML = items.map((i) => (
        '<div class="item">' +
          '<span class="sev sev-' + i.severity + '">' + i.severity + '</span>' +
          '<div>' +
            '<div class="item-title">' + esc(i.key) + (i.line ? ' · line ' + i.line : '') + '</div>' +
            '<div class="item-desc">' + esc(i.message) + '</div>' +
          '</div>' +
          '<span class="tag">' + esc(i.code) + '</span>' +
        '</div>'
      )).join('');
    }

    function renderRules() {
      const grid = document.getElementById('rulesGrid');
      const items = (report?.rules || []).filter((r) => {
        if (!query) return true;
        return (r.id + ' ' + r.name + ' ' + r.severity).toLowerCase().includes(query);
      });
      grid.innerHTML = items.map((r) => (
        '<div class="rule-card">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">' +
            '<span class="tag">' + esc(r.id) + '</span>' +
            '<span class="sev sev-' + r.severity + '">' + r.severity + '</span>' +
          '</div>' +
          '<div style="font-size:13px;font-weight:700;margin-bottom:4px">' + esc(r.name) + '</div>' +
          '<div style="font-size:11.5px;color:var(--muted)">' + esc(r.remediation) + '</div>' +
        '</div>'
      )).join('');
    }

    function renderAll(data) {
      report = data;
      document.getElementById('versionTag').textContent = 'v' + data.meta.version;
      document.getElementById('workspaceLabel').textContent = data.meta.projectName + ' // ' + data.meta.cwd;

      const s = data.score;
      const arc = document.getElementById('scoreArc');
      const circ = 213.6;
      arc.style.strokeDashoffset = String(circ - (circ * s) / 100);
      const color = s >= 85 ? '#05ffa1' : s >= 60 ? '#facc15' : '#ff2a6d';
      arc.style.stroke = color;
      document.getElementById('scoreNum').textContent = s;
      document.getElementById('scoreNum').style.color = color;

      const tier = document.getElementById('scoreTier');
      tier.textContent = s >= 85 ? 'SYNAPTIC STABLE' : s >= 60 ? 'NEURAL DRIFT' : 'CYBERPSYCHOSIS ALERT';
      tier.style.color = color;
      document.getElementById('latencyLabel').textContent = 'Scan latency: ' + data.scan.durationMs + 'ms';

      document.getElementById('leaksNum').textContent = data.scan.findings.length;
      document.getElementById('leaksNum').style.color = data.scan.findings.length > 0 ? '#ff5c8d' : '#05ffa1';
      document.getElementById('filesLabel').textContent = data.scan.scannedFiles + ' files scanned';

      document.getElementById('driftNum').textContent = data.check.issues.length;
      document.getElementById('driftNum').style.color = data.check.issues.length > 0 ? '#fde047' : '#05ffa1';
      document.getElementById('keysLabel').textContent = data.check.totalKeys + ' keys audited';

      document.getElementById('typesNum').textContent = data.types.keyCount;
      document.getElementById('typesNum').style.color = '#00f0ff';
      document.getElementById('sourcesLabel').textContent = 'From ' + (data.types.sources.join(', ') || 'none');

      document.getElementById('cntRadar').textContent = data.scan.findings.length;
      document.getElementById('cntDrift').textContent = data.check.issues.length;
      document.getElementById('cntTypes').textContent = data.types.keyCount;
      document.getElementById('cntRules').textContent = (data.rules || []).length;

      document.getElementById('schemaTag').textContent = data.check.schemaPath ? 'envguard.json active' : 'No schema file';
      document.getElementById('typesCode').innerHTML = highlightTs(data.types.content);

      document.getElementById('syncTag').textContent = data.syncPreview.available
        ? (data.syncPreview.added.length + ' key(s) queued')
        : 'No .env found';
      const syncRaw = data.syncPreview.available
        ? (data.syncPreview.content || '// .env.example is already synchronized.')
        : '// Create a local .env file to preview safe redacted syncing into .env.example.';
      document.getElementById('syncCode').innerHTML = esc(syncRaw)
        .split('\\n')
        .map((ln) => ln.startsWith('#') ? '<span class="diff-com">' + ln + '</span>' : '<span class="diff-add">' + ln + '</span>')
        .join('\\n');

      renderRadar();
      renderDrift();
      renderRules();

      const totalF = data.scan.findings.length || 1;
      const cCnt = data.scan.findings.filter((f) => f.severity === 'critical').length;
      const hCnt = data.scan.findings.filter((f) => f.severity === 'high').length;
      const mCnt = data.scan.findings.filter((f) => f.severity === 'medium').length;
      document.getElementById('sevBar').innerHTML =
        data.scan.findings.length === 0
          ? '<div style="width:100%;background:#05ffa1"></div>'
          : '<div style="width:' + ((cCnt / totalF) * 100) + '%;background:#ff2a6d"></div>' +
            '<div style="width:' + ((hCnt / totalF) * 100) + '%;background:#a78bfa"></div>' +
            '<div style="width:' + ((mCnt / totalF) * 100) + '%;background:#facc15"></div>';
    }

    async function load(notify = false) {
      const res = await fetch('/api/report');
      const data = await res.json();
      renderAll(data);
      if (notify) toast('Telemetry synced (' + data.scan.durationMs + 'ms)');
    }

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById('panel-' + btn.dataset.tab).classList.add('active');
        document.getElementById('sevFilters').style.visibility = btn.dataset.tab === 'radar' ? 'visible' : 'hidden';
      });
    });

    document.querySelectorAll('.chip').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.chip').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        sevFilter = btn.dataset.sev;
        renderRadar();
      });
    });

    const searchInput = document.getElementById('searchInput');
    searchInput.addEventListener('input', (e) => {
      query = e.target.value.trim().toLowerCase();
      renderRadar();
      renderDrift();
      renderRules();

      const totalF = data.scan.findings.length || 1;
      const cCnt = data.scan.findings.filter((f) => f.severity === 'critical').length;
      const hCnt = data.scan.findings.filter((f) => f.severity === 'high').length;
      const mCnt = data.scan.findings.filter((f) => f.severity === 'medium').length;
      document.getElementById('sevBar').innerHTML =
        data.scan.findings.length === 0
          ? '<div style="width:100%;background:#05ffa1"></div>'
          : '<div style="width:' + ((cCnt / totalF) * 100) + '%;background:#ff2a6d"></div>' +
            '<div style="width:' + ((hCnt / totalF) * 100) + '%;background:#a78bfa"></div>' +
            '<div style="width:' + ((mCnt / totalF) * 100) + '%;background:#facc15"></div>';
    });
    window.addEventListener('keydown', (e) => {
      if (document.activeElement === searchInput) {
        if (e.key === 'Escape') searchInput.blur();
        return;
      }
      if (e.key === '/') {
        e.preventDefault();
        searchInput.focus();
      } else if (e.key === 'r' || e.key === 'R') {
        load(true);
      } else if (['1', '2', '3', '4', '5'].includes(e.key)) {
        const tabs = document.querySelectorAll('.tab');
        const target = tabs[Number(e.key) - 1];
        if (target) target.click();
      }
    });

    document.getElementById('rescanBtn').addEventListener('click', () => load(true));
    document.getElementById('badgeBtn').addEventListener('click', () => { window.location.href = '/api/badge.svg'; });
    document.getElementById('htmlBtn').addEventListener('click', () => { window.location.href = '/api/report.html'; });
    document.getElementById('sarifBtn').addEventListener('click', () => { window.location.href = '/api/sarif'; });
    document.getElementById('writeTypesBtn').addEventListener('click', async () => {
      const r = await fetch('/api/actions/types', { method: 'POST' });
      const j = await r.json();
      toast(j.ok ? ('Wrote ' + j.file + ' (' + j.keyCount + ' keys)') : ('Error: ' + j.error));
    });
    document.getElementById('applySyncBtn').addEventListener('click', async () => {
      const r = await fetch('/api/actions/sync', { method: 'POST' });
      const j = await r.json();
      toast(j.ok ? ('Synced ' + j.addedCount + ' key(s) into .env.example') : ('Sync skipped: ' + j.error));
      if (j.ok) load(false);
    });
    document.getElementById('baselineBtn').addEventListener('click', async () => {
      const r = await fetch('/api/actions/baseline', { method: 'POST' });
      const j = await r.json();
      toast(j.ok ? ('Baseline saved (' + j.count + ' fingerprint(s))') : ('Error: ' + j.error));
      if (j.ok) load(false);
    });

    // Live SSE file-change reload stream
    try {
      const es = new EventSource('/api/events');
      es.addEventListener('change', () => load(true));
      es.onerror = () => {
        const tag = document.getElementById('sseTag');
        if (tag) tag.textContent = 'POLL';
      };
    } catch {}
    document.getElementById('copyTypesBtn').addEventListener('click', async () => {
      await navigator.clipboard.writeText(report?.types?.content || '');
      toast('Copied env.d.ts to clipboard');
    });
    document.getElementById('downloadTypesBtn').addEventListener('click', () => {
      const blob = new Blob([report?.types?.content || ''], { type: 'text/plain;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'env.d.ts';
      a.click();
      URL.revokeObjectURL(a.href);
      toast('Downloaded env.d.ts');
    });

    load(false);
  </script>
</body>
</html>`;
}

/**
 * Start the zero-dependency local HTTP UI server.
 * @param {{ cwd?: string, port?: number, host?: string, envFile?: string, exampleFile?: string, schemaFile?: string, version?: string }} [options]
 * @returns {Promise<{ server: http.Server, url: string, port: number }>}
 */
export function startUiServer(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 4321;

  const sseClients = new Set();
  let watcher = null;
  let debounceTimer = null;
  try {
    watcher = fs.watch(cwd, { recursive: true }, (_evt, filename) => {
      if (!filename || /node_modules|\.git|\.envguard-cache/.test(filename)) return;
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        for (const client of sseClients) {
          try {
            client.write(`event: change\ndata: ${JSON.stringify({ file: filename })}\n\n`);
          } catch {
            sseClients.delete(client);
          }
        }
      }, 200);
    });
  } catch {
    // Non-watchable filesystem fallback
  }

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${host}:${port}`);

    if (reqUrl.pathname === '/api/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      res.write('event: connected\ndata: {"live":true}\n\n');
      sseClients.add(res);
      req.on('close', () => sseClients.delete(res));
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/api/actions/baseline') {
      try {
        const scan = scanDirectory(cwd);
        const saved = writeBaseline(cwd, scan.findings);
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: true, count: saved.count }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: err.message }));
      }
      return;
    }

    if (reqUrl.pathname === '/api/report') {
      const report = buildDashboardReport({
        cwd,
        envFile: options.envFile,
        exampleFile: options.exampleFile,
        schemaFile: options.schemaFile,
        version: options.version,
      });
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(report));
      return;
    }

    if (reqUrl.pathname === '/api/sarif') {
      const scan = scanDirectory(cwd, { baseline: true });
  scan.findings = scan.findings.map((f) => ({
    ...f,
    context: readRedactedContext(cwd, f),
  }));
      const sarif = formatScanSarif(scan, options.version || '1.3.0');
      res.writeHead(200, {
        'Content-Type': 'application/sarif+json; charset=utf-8',
        'Content-Disposition': 'attachment; filename="envguard.sarif"',
      });
      res.end(sarif);
      return;
    }

    if (reqUrl.pathname === '/api/report.html') {
      const scan = scanDirectory(cwd, { baseline: true });
  scan.findings = scan.findings.map((f) => ({
    ...f,
    context: readRedactedContext(cwd, f),
  }));
      const html = formatScanHtml(scan, {
        projectName: path.basename(cwd),
        version: options.version || '1.3.2',
      });
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Disposition': 'attachment; filename="envguard-audit-report.html"',
      });
      res.end(html);
      return;
    }

    if (reqUrl.pathname === '/api/badge.svg') {
      const report = buildDashboardReport({
        cwd,
        envFile: options.envFile,
        exampleFile: options.exampleFile,
        schemaFile: options.schemaFile,
        version: options.version || '1.3.2',
      });
      const svg = generateScoreBadge(report.score);
      res.writeHead(200, {
        'Content-Type': 'image/svg+xml; charset=utf-8',
        'Content-Disposition': 'attachment; filename="envguard-score.svg"',
      });
      res.end(svg);
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/api/actions/types') {
      try {
        const result = generateTypes({ cwd, exampleFile: options.exampleFile, schemaFile: options.schemaFile });
        const outPath = path.resolve(cwd, 'env.d.ts');
        fs.writeFileSync(outPath, result.content, 'utf8');
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: true, file: 'env.d.ts', keyCount: result.keyCount }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: err.message }));
      }
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/api/actions/sync') {
      try {
        const result = syncExample({ cwd, envFile: options.envFile, exampleFile: options.exampleFile, dryRun: false });
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: true, addedCount: result.added.length }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: err.message }));
      }
      return;
    }

    if (reqUrl.pathname === '/' || reqUrl.pathname === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderDashboardHtml());
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  server.on('close', () => {
    if (watcher) {
      try { watcher.close(); } catch {}
    }
    for (const client of sseClients) {
      try { client.end(); } catch {}
    }
    sseClients.clear();
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        server,
        port: actualPort,
        url: `http://${host}:${actualPort}`,
      });
    });
  });
}
