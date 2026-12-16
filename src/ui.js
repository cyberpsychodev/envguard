/**
 * Zero-dependency local Web UI dashboard for envguard (`envguard ui`).
 * Powered by Node's built-in `node:http` module — no bundler or external packages.
 */

import http from 'node:http';
import path from 'node:path';
import { checkEnv } from './validator.js';
import { scanDirectory } from './scanner.js';
import { generateTypes } from './typegen.js';
import { syncExample } from './sync.js';
import { formatScanSarif } from './reporters.js';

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
  const scan = scanDirectory(cwd);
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

  return {
    meta: {
      projectName: path.basename(cwd),
      cwd,
      version: options.version || '1.1.0',
      generatedAt: new Date().toISOString(),
    },
    score,
    check,
    scan,
    types,
    syncPreview,
  };
}

/**
 * Render the standalone HTML dashboard.
 */
function renderDashboardHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>envguard — Security & .env Audit Dashboard</title>
  <style>
    :root {
      --bg: #070b14;
      --bg-elev: #0d1424;
      --bg-card: rgba(15, 23, 42, 0.78);
      --border: rgba(148, 163, 184, 0.14);
      --border-strong: rgba(56, 189, 248, 0.35);
      --text: #e2e8f0;
      --muted: #94a3b8;
      --cyan: #38bdf8;
      --emerald: #10b981;
      --amber: #f59e0b;
      --rose: #f43f5e;
      --purple: #a855f7;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      font-family: var(--sans);
      background:
        radial-gradient(900px 500px at 15% -10%, rgba(56, 189, 248, 0.14), transparent 60%),
        radial-gradient(700px 450px at 90% 0%, rgba(168, 85, 247, 0.12), transparent 55%),
        var(--bg);
      color: var(--text);
      min-height: 100vh;
      line-height: 1.5;
    }

    .shell {
      max-width: 1200px;
      margin: 0 auto;
      padding: 28px 24px 64px;
    }

    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      flex-wrap: wrap;
      padding-bottom: 22px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 24px;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 14px;
    }

    .logo {
      width: 42px;
      height: 42px;
      border-radius: 12px;
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.25), rgba(16, 185, 129, 0.22));
      border: 1px solid var(--border-strong);
      display: grid;
      place-items: center;
      box-shadow: 0 0 24px rgba(56, 189, 248, 0.18);
    }

    .brand h1 {
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.02em;
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .pill {
      font-size: 11px;
      font-family: var(--mono);
      padding: 2px 8px;
      border-radius: 999px;
      background: rgba(56, 189, 248, 0.12);
      color: var(--cyan);
      border: 1px solid rgba(56, 189, 248, 0.28);
    }

    .brand p {
      font-size: 13px;
      color: var(--muted);
      font-family: var(--mono);
      margin-top: 2px;
    }

    .actions {
      display: flex;
      gap: 10px;
      align-items: center;
    }

    button {
      font-family: var(--sans);
      font-size: 13px;
      font-weight: 600;
      padding: 9px 15px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--bg-elev);
      color: var(--text);
      cursor: pointer;
      transition: all 0.16s ease;
    }

    button:hover {
      border-color: var(--border-strong);
      transform: translateY(-1px);
    }

    button.primary {
      background: linear-gradient(135deg, #0ea5e9, #10b981);
      border-color: transparent;
      color: #03111c;
    }

    .kpi-grid {
      display: grid;
      grid-template-columns: 1.3fr repeat(3, 1fr);
      gap: 16px;
      margin-bottom: 24px;
    }

    @media (max-width: 900px) {
      .kpi-grid { grid-template-columns: 1fr 1fr; }
    }

    .card {
      background: var(--bg-card);
      backdrop-filter: blur(12px);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 18px 20px;
    }

    .score-card {
      display: flex;
      align-items: center;
      gap: 18px;
    }

    .ring-wrap {
      position: relative;
      width: 74px;
      height: 74px;
      flex-shrink: 0;
    }

    .ring-wrap svg {
      transform: rotate(-90deg);
      width: 74px;
      height: 74px;
    }

    .ring-value {
      position: absolute;
      inset: 0;
      display: grid;
      place-items: center;
      font-family: var(--mono);
      font-size: 20px;
      font-weight: 700;
    }

    .kpi-label {
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--muted);
      margin-bottom: 6px;
    }

    .kpi-val {
      font-size: 28px;
      font-weight: 700;
      font-family: var(--mono);
      letter-spacing: -0.02em;
    }

    .kpi-sub {
      font-size: 12px;
      color: var(--muted);
      margin-top: 4px;
    }

    .tabs {
      display: flex;
      gap: 8px;
      margin-bottom: 18px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 12px;
      flex-wrap: wrap;
    }

    .tab {
      background: transparent;
      border: 1px solid transparent;
      color: var(--muted);
      padding: 8px 14px;
      border-radius: 9px;
      font-size: 13px;
    }

    .tab.active {
      background: rgba(56, 189, 248, 0.12);
      border-color: rgba(56, 189, 248, 0.3);
      color: var(--cyan);
    }

    .panel { display: none; }
    .panel.active { display: block; }

    .toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 14px;
      gap: 12px;
      flex-wrap: wrap;
    }

    .filters { display: flex; gap: 8px; }
    .filter-btn {
      font-size: 12px;
      padding: 5px 11px;
      border-radius: 999px;
      background: rgba(148, 163, 184, 0.08);
    }
    .filter-btn.active {
      background: rgba(56, 189, 248, 0.18);
      border-color: var(--cyan);
      color: var(--cyan);
    }

    .finding-list {
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .finding {
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 15px 17px;
      background: rgba(9, 14, 26, 0.8);
      display: grid;
      grid-template-columns: auto 1fr auto;
      gap: 14px;
      align-items: start;
    }

    .badge {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      padding: 3px 9px;
      border-radius: 6px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }

    .sev-critical, .sev-error {
      background: rgba(244, 63, 94, 0.16);
      color: #fb7185;
      border: 1px solid rgba(244, 63, 94, 0.35);
    }

    .sev-high {
      background: rgba(168, 85, 247, 0.16);
      color: #d8b4fe;
      border: 1px solid rgba(168, 85, 247, 0.35);
    }

    .sev-medium, .sev-warning {
      background: rgba(245, 158, 11, 0.16);
      color: #fcd34d;
      border: 1px solid rgba(245, 158, 11, 0.35);
    }

    .sev-ok {
      background: rgba(16, 185, 129, 0.15);
      color: #34d399;
      border: 1px solid rgba(16, 185, 129, 0.35);
    }

    .finding-title {
      font-weight: 600;
      font-size: 14px;
      margin-bottom: 4px;
    }

    .finding-meta {
      font-family: var(--mono);
      font-size: 12px;
      color: var(--cyan);
      margin-bottom: 6px;
    }

    .finding-fix {
      font-size: 12.5px;
      color: var(--muted);
    }

    .entropy-box {
      text-align: right;
      min-width: 115px;
    }

    .entropy-bar {
      height: 6px;
      border-radius: 999px;
      background: rgba(148, 163, 184, 0.15);
      overflow: hidden;
      margin-top: 5px;
    }

    .entropy-fill {
      height: 100%;
      background: linear-gradient(90deg, var(--amber), var(--rose));
    }

    pre.code {
      font-family: var(--mono);
      font-size: 12.5px;
      background: #050811;
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
      overflow-x: auto;
      color: #cbd5e1;
      line-height: 1.65;
    }

    .empty {
      text-align: center;
      padding: 40px 20px;
      color: var(--emerald);
      font-weight: 600;
    }

    .toast {
      position: fixed;
      bottom: 22px;
      right: 22px;
      background: #0f172a;
      border: 1px solid var(--border-strong);
      color: var(--cyan);
      padding: 10px 16px;
      border-radius: 10px;
      font-size: 13px;
      opacity: 0;
      transform: translateY(8px);
      transition: all 0.2s ease;
      pointer-events: none;
    }
    .toast.show { opacity: 1; transform: translateY(0); }
  </style>
</head>
<body>
  <div class="shell">
    <header>
      <div class="brand">
        <div class="logo">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="m9 12 2 2 4-4" stroke="#10b981"/>
          </svg>
        </div>
        <div>
          <h1>envguard <span class="pill" id="versionPill">v1.1.0</span></h1>
          <p id="projectPath">Loading workspace...</p>
        </div>
      </div>
      <div class="actions">
        <button id="downloadSarifBtn">Export SARIF</button>
        <button class="primary" id="rescanBtn">↻ Rescan Now</button>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="card score-card">
        <div class="ring-wrap">
          <svg viewBox="0 0 80 80">
            <circle cx="40" cy="40" r="33" fill="none" stroke="rgba(148,163,184,0.16)" stroke-width="7" />
            <circle id="scoreRing" cx="40" cy="40" r="33" fill="none" stroke="#10b981" stroke-width="7"
              stroke-linecap="round" stroke-dasharray="207.3" stroke-dashoffset="207.3" />
          </svg>
          <div class="ring-value" id="scoreVal">--</div>
        </div>
        <div>
          <div class="kpi-label">Security Score</div>
          <div style="font-weight:700;font-size:15px" id="scoreGrade">Scanning...</div>
          <div class="kpi-sub" id="scanDuration">--</div>
        </div>
      </div>

      <div class="card">
        <div class="kpi-label">Secret Leaks</div>
        <div class="kpi-val" id="leaksCount">--</div>
        <div class="kpi-sub" id="filesScanned">-- files scanned</div>
      </div>

      <div class="card">
        <div class="kpi-label">Env Drift & Schema</div>
        <div class="kpi-val" id="driftCount">--</div>
        <div class="kpi-sub" id="keysChecked">-- keys audited</div>
      </div>

      <div class="card">
        <div class="kpi-label">Typed Env Keys</div>
        <div class="kpi-val" id="typesCount">--</div>
        <div class="kpi-sub" id="typesSources">env.d.ts ready</div>
      </div>
    </section>

    <nav class="tabs">
      <button class="tab active" data-tab="radar">Secret Radar</button>
      <button class="tab" data-tab="drift">Env Drift & Schema</button>
      <button class="tab" data-tab="types">TypeScript (env.d.ts)</button>
      <button class="tab" data-tab="sync">Safe Sync Preview</button>
    </nav>

    <section id="panel-radar" class="panel active card">
      <div class="toolbar">
        <div style="font-weight:600">Detected Secret Leaks</div>
        <div class="filters">
          <button class="filter-btn active" data-sev="all">All</button>
          <button class="filter-btn" data-sev="critical">Critical</button>
          <button class="filter-btn" data-sev="high">High</button>
          <button class="filter-btn" data-sev="medium">Medium</button>
        </div>
      </div>
      <div class="finding-list" id="findingsList"></div>
    </section>

    <section id="panel-drift" class="panel card">
      <div class="toolbar">
        <div style="font-weight:600">.env Drift & Schema Audit</div>
        <span class="pill" id="schemaStatus">Schema check</span>
      </div>
      <div class="finding-list" id="driftList"></div>
    </section>

    <section id="panel-types" class="panel card">
      <div class="toolbar">
        <div style="font-weight:600">Generated NodeJS.ProcessEnv Declarations</div>
        <button id="copyTypesBtn">Copy env.d.ts</button>
      </div>
      <pre class="code" id="typesCode"></pre>
    </section>

    <section id="panel-sync" class="panel card">
      <div class="toolbar">
        <div style="font-weight:600">Safe .env → .env.example Redacted Sync Preview</div>
        <span class="pill" id="syncStatus">Dry-run</span>
      </div>
      <pre class="code" id="syncCode"></pre>
    </section>

    <footer style="margin-top:32px;padding-top:16px;border-top:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--muted);font-family:var(--mono);flex-wrap:wrap;gap:8px;">
      <span>envguard · Zero-dependency security &amp; .env auditor</span>
      <span>Crafted by <a href="https://github.com/cyberpsychodev" target="_blank" rel="noreferrer" style="color:var(--cyan);text-decoration:none;font-weight:700;">cyberpsychodev</a></span>
    </footer>
  </div>

  <div class="toast" id="toast"></div>

  <script>
    let latestReport = null;
    let activeSeverity = 'all';

    function showToast(msg) {
      const el = document.getElementById('toast');
      el.textContent = msg;
      el.classList.add('show');
      setTimeout(() => el.classList.remove('show'), 2200);
    }

    function escapeHtml(str) {
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
    }

    function renderFindings() {
      const list = document.getElementById('findingsList');
      const items = (latestReport?.scan?.findings || []).filter(
        (f) => activeSeverity === 'all' || f.severity === activeSeverity
      );

      if (items.length === 0) {
        list.innerHTML = '<div class="empty">✔ Zero secret leaks detected for this filter.</div>';
        return;
      }

      list.innerHTML = items.map((f) => {
        const entHtml = f.entropy !== null
          ? '<div class="entropy-box"><div style="font-size:11px;color:#94a3b8;font-family:var(--mono)">H=' + f.entropy + ' bits</div>' +
            '<div class="entropy-bar"><div class="entropy-fill" style="width:' + Math.min(100, (f.entropy / 6) * 100) + '%"></div></div></div>'
          : '<div class="entropy-box"><span class="pill">' + escapeHtml(f.ruleId) + '</span></div>';

        return (
          '<div class="finding">' +
            '<span class="badge sev-' + f.severity + '">' + f.severity + '</span>' +
            '<div>' +
              '<div class="finding-title">' + escapeHtml(f.ruleName) + '</div>' +
              '<div class="finding-meta">' + escapeHtml(f.file) + ':' + f.line + ':' + f.column + ' &nbsp;·&nbsp; match: ' + escapeHtml(f.redactedMatch) + '</div>' +
              '<div class="finding-fix">' + escapeHtml(f.remediation) + '</div>' +
            '</div>' +
            entHtml +
          '</div>'
        );
      }).join('');
    }

    function renderReport(data) {
      latestReport = data;
      document.getElementById('versionPill').textContent = 'v' + data.meta.version;
      document.getElementById('projectPath').textContent = data.meta.projectName + ' — ' + data.meta.cwd;

      const score = data.score;
      const ring = document.getElementById('scoreRing');
      const circ = 207.3;
      ring.style.strokeDashoffset = String(circ - (circ * score) / 100);
      ring.style.stroke = score >= 85 ? '#10b981' : score >= 60 ? '#f59e0b' : '#f43f5e';
      document.getElementById('scoreVal').textContent = score;
      document.getElementById('scoreGrade').textContent =
        score >= 90 ? 'Hardened' : score >= 70 ? 'Needs Attention' : 'Action Required';
      document.getElementById('scanDuration').textContent = 'Scanned in ' + data.scan.durationMs + 'ms';

      document.getElementById('leaksCount').textContent = data.scan.findings.length;
      document.getElementById('leaksCount').style.color = data.scan.findings.length > 0 ? '#fb7185' : '#34d399';
      document.getElementById('filesScanned').textContent = data.scan.scannedFiles + ' files scanned';

      document.getElementById('driftCount').textContent = data.check.issues.length;
      document.getElementById('driftCount').style.color = data.check.issues.length > 0 ? '#fcd34d' : '#34d399';
      document.getElementById('keysChecked').textContent = data.check.totalKeys + ' keys audited';

      document.getElementById('typesCount').textContent = data.types.keyCount;
      document.getElementById('typesSources').textContent = 'From ' + (data.types.sources.join(', ') || 'none');

      renderFindings();

      const driftList = document.getElementById('driftList');
      document.getElementById('schemaStatus').textContent = data.check.schemaPath ? 'envguard.json active' : 'No schema file';
      if (data.check.issues.length === 0) {
        driftList.innerHTML = '<div class="empty">✔ Zero .env drift or schema violations.</div>';
      } else {
        driftList.innerHTML = data.check.issues.map((i) => (
          '<div class="finding">' +
            '<span class="badge sev-' + i.severity + '">' + i.severity + '</span>' +
            '<div>' +
              '<div class="finding-title">' + escapeHtml(i.key) + (i.line ? ' (line ' + i.line + ')' : '') + '</div>' +
              '<div class="finding-fix">' + escapeHtml(i.message) + '</div>' +
            '</div>' +
            '<span class="pill">' + escapeHtml(i.code) + '</span>' +
          '</div>'
        )).join('');
      }

      document.getElementById('typesCode').textContent = data.types.content;
      document.getElementById('syncStatus').textContent = data.syncPreview.available
        ? (data.syncPreview.added.length + ' key(s) to add')
        : 'No .env file found';
      document.getElementById('syncCode').textContent = data.syncPreview.available
        ? (data.syncPreview.content || '// .env.example is already up to date.')
        : '// Create a .env file to preview safe redacted syncing into .env.example.';
    }

    async function loadReport(notify = false) {
      const res = await fetch('/api/report');
      const data = await res.json();
      renderReport(data);
      if (notify) showToast('Rescan complete (' + data.scan.durationMs + 'ms)');
    }

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById('panel-' + btn.dataset.tab).classList.add('active');
      });
    });

    document.querySelectorAll('.filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.filter-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        activeSeverity = btn.dataset.sev;
        renderFindings();
      });
    });

    document.getElementById('rescanBtn').addEventListener('click', () => loadReport(true));
    document.getElementById('copyTypesBtn').addEventListener('click', async () => {
      await navigator.clipboard.writeText(latestReport?.types?.content || '');
      showToast('Copied env.d.ts to clipboard');
    });
    document.getElementById('downloadSarifBtn').addEventListener('click', () => {
      window.location.href = '/api/sarif';
    });

    loadReport(false);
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

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${host}:${port}`);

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
      const scan = scanDirectory(cwd);
      const sarif = formatScanSarif(scan, options.version || '1.1.0');
      res.writeHead(200, {
        'Content-Type': 'application/sarif+json; charset=utf-8',
        'Content-Disposition': 'attachment; filename="envguard.sarif"',
      });
      res.end(sarif);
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
