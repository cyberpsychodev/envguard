/**
 * Terminal, JSON, and SARIF 2.1.0 reporters for envguard.
 */

const useColor =
  !process.env.NO_COLOR &&
  (process.env.FORCE_COLOR === '1' || process.stdout.isTTY);

const c = {
  reset: (s) => (useColor ? `\x1b[0m${s}\x1b[0m` : s),
  bold: (s) => (useColor ? `\x1b[1m${s}\x1b[0m` : s),
  dim: (s) => (useColor ? `\x1b[2m${s}\x1b[0m` : s),
  red: (s) => (useColor ? `\x1b[31m${s}\x1b[0m` : s),
  green: (s) => (useColor ? `\x1b[32m${s}\x1b[0m` : s),
  yellow: (s) => (useColor ? `\x1b[33m${s}\x1b[0m` : s),
  cyan: (s) => (useColor ? `\x1b[36m${s}\x1b[0m` : s),
  magenta: (s) => (useColor ? `\x1b[35m${s}\x1b[0m` : s),
};

export { c as colors };

/**
 * Format `envguard check` results for terminal output.
 * @param {ReturnType<import('./validator.js').checkEnv>} result
 * @returns {string}
 */
export function formatCheckText(result) {
  const lines = [];
  lines.push(c.bold('envguard check'));
  lines.push(c.dim(`  Keys checked: ${result.totalKeys}`));

  if (result.issues.length === 0) {
    lines.push('');
    lines.push(c.green('  ✔ All environment checks passed. Zero drift or schema violations.'));
    return lines.join('\n');
  }

  lines.push('');
  for (const issue of result.issues) {
    const badge =
      issue.severity === 'error'
        ? c.red('ERROR')
        : c.yellow('WARN ');
    const loc = issue.line ? c.dim(` (line ${issue.line})`) : '';
    lines.push(`  ${badge}  ${c.cyan(issue.key)}${loc}  ${issue.message} ${c.dim(`[${issue.code}]`)}`);
  }

  const errors = result.issues.filter((i) => i.severity === 'error').length;
  const warnings = result.issues.filter((i) => i.severity === 'warning').length;
  lines.push('');
  lines.push(
    `  Summary: ${errors > 0 ? c.red(`${errors} error(s)`) : c.green('0 errors')}, ${
      warnings > 0 ? c.yellow(`${warnings} warning(s)`) : c.dim('0 warnings')
    }`
  );

  return lines.join('\n');
}

/**
 * Format `envguard scan` results for terminal output.
 * @param {ReturnType<import('./scanner.js').scanDirectory>} result
 * @returns {string}
 */
export function formatScanText(result) {
  const lines = [];
  lines.push(c.bold('envguard scan'));
  lines.push(c.dim(`  Scanned ${result.scannedFiles} file(s) in ${result.durationMs}ms`));

  if (result.findings.length === 0) {
    lines.push('');
    lines.push(c.green('  ✔ No leaked secrets detected.'));
    return lines.join('\n');
  }

  lines.push('');
  for (const f of result.findings) {
    const sevBadge =
      f.severity === 'critical'
        ? c.red('CRITICAL')
        : f.severity === 'high'
          ? c.magenta('HIGH    ')
          : c.yellow('MEDIUM  ');
    const entropyNote = f.entropy !== null ? c.dim(` (H=${f.entropy} bits/char)`) : '';
    lines.push(
      `  ${sevBadge} ${c.bold(f.ruleName)} ${c.dim(`[${f.ruleId}]`)}${entropyNote}`
    );
    lines.push(`           ${c.cyan(`${f.file}:${f.line}:${f.column}`)}  match: ${c.dim(f.redactedMatch)}`);
    lines.push(`           ${c.dim('Fix: ' + f.remediation)}`);
  }

  lines.push('');
  lines.push(c.red(`  ✖ Found ${result.findings.length} potential secret leak(s).`));
  return lines.join('\n');
}

/**
 * Convert `envguard scan` findings to SARIF 2.1.0 for GitHub Code Scanning.
 * @param {ReturnType<import('./scanner.js').scanDirectory>} result
 * @param {string} [version]
 */
export function formatScanSarif(result, version = '1.0.0') {
  const rulesMap = new Map();
  for (const f of result.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleName,
        shortDescription: { text: f.ruleName },
        help: { text: f.remediation },
        defaultConfiguration: {
          level: f.severity === 'medium' ? 'warning' : 'error',
        },
      });
    }
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'envguard',
            version,
            informationUri: 'https://github.com/cyberpsychodev/envguard',
            rules: Array.from(rulesMap.values()),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === 'medium' ? 'warning' : 'error',
          message: {
            text: `${f.ruleName} detected (${f.redactedMatch}). ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: f.line,
                  startColumn: f.column,
                },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

/**
 * Format `envguard diff` results for terminal output.
 * @param {ReturnType<import('./diff.js').diffEnvFiles>} result
 */
export function formatDiffText(result) {
  const lines = [];
  lines.push(c.bold('envguard diff'));
  lines.push(c.dim(`  ${result.fileA}  →  ${result.fileB}`));

  if (!result.hasDifferences) {
    lines.push('');
    lines.push(c.green(`  ✔ Files are identical (${result.unchanged.length} key(s)).`));
    return lines.join('\n');
  }

  lines.push('');
  for (const item of result.added) {
    lines.push(`  ${c.green('+ ADD')}  ${c.cyan(item.key)}=${c.dim(item.value)}`);
  }
  for (const item of result.removed) {
    lines.push(`  ${c.red('- DEL')}  ${c.cyan(item.key)}=${c.dim(item.value)}`);
  }
  for (const item of result.changed) {
    lines.push(`  ${c.yellow('~ MOD')}  ${c.cyan(item.key)}: ${c.dim(item.from)} → ${c.dim(item.to)}`);
  }

  lines.push('');
  lines.push(
    `  Summary: ${c.green(`+${result.added.length}`)}, ${c.red(`-${result.removed.length}`)}, ${c.yellow(`~${result.changed.length}`)}, ${c.dim(`${result.unchanged.length} unchanged`)}`
  );
  return lines.join('\n');
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Export a self-contained Cyberpsychosis-styled HTML audit report (`--format html`).
 * @param {ReturnType<import('./scanner.js').scanDirectory>} result
 * @param {{ projectName?: string, version?: string }} [meta]
 */
export function formatScanHtml(result, meta = {}) {
  const version = meta.version || '1.3.0';
  const projectName = meta.projectName || 'repository';
  const generatedAt = new Date().toISOString();
  const critical = result.findings.filter((f) => f.severity === 'critical').length;
  const high = result.findings.filter((f) => f.severity === 'high').length;
  const medium = result.findings.filter((f) => f.severity === 'medium').length;

  const rows =
    result.findings.length === 0
      ? `<tr><td colspan="5" style="text-align:center;color:#05ffa1;padding:28px;font-weight:700">✔ Zero secret leaks detected.</td></tr>`
      : result.findings
          .map(
            (f) => `<tr>
          <td><span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
          <td><code>${escapeHtml(f.ruleId)}</code></td>
          <td><strong>${escapeHtml(f.ruleName)}</strong><div class="sub">${escapeHtml(f.remediation)}</div></td>
          <td><code>${escapeHtml(f.file)}:${f.line}:${f.column}</code></td>
          <td><code>${escapeHtml(f.redactedMatch)}</code>${f.entropy !== null ? `<div class="sub">H=${f.entropy}</div>` : ''}</td>
        </tr>`
          )
          .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>envguard Security Audit Report — ${escapeHtml(projectName)}</title>
<style>
  body{margin:0;background:#03050a;color:#edf2f7;font-family:Inter,-apple-system,Segoe UI,sans-serif;padding:32px 20px}
  .wrap{max-width:1100px;margin:0 auto}
  .card{background:rgba(12,17,30,.72);border:1px solid rgba(255,255,255,.1);border-radius:18px;padding:22px 24px;margin-bottom:18px}
  h1{margin:0 0 6px;font-size:24px;letter-spacing:-.02em}
  .meta{color:#7f8ea3;font-family:ui-monospace,Menlo,monospace;font-size:12px}
  .kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}
  .kpi{background:rgba(5,9,18,.7);border:1px solid rgba(255,255,255,.08);border-radius:14px;padding:14px 16px}
  .kpi b{display:block;font-size:26px;font-family:ui-monospace,Menlo,monospace;margin-top:4px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:12px 10px;border-bottom:1px solid rgba(255,255,255,.07);vertical-align:top}
  th{color:#7f8ea3;font-family:ui-monospace,Menlo,monospace;font-size:11px;text-transform:uppercase}
  code{font-family:ui-monospace,Menlo,monospace;color:#00f0ff;font-size:12px}
  .sub{color:#7f8ea3;font-size:11.5px;margin-top:4px}
  .sev{font-family:ui-monospace,Menlo,monospace;font-size:10.5px;font-weight:800;padding:3px 8px;border-radius:6px;text-transform:uppercase}
  .sev-critical{background:rgba(255,42,109,.18);color:#ff5c8d;border:1px solid rgba(255,42,109,.4)}
  .sev-high{background:rgba(167,139,250,.18);color:#c4b5fd;border:1px solid rgba(167,139,250,.4)}
  .sev-medium{background:rgba(250,204,21,.15);color:#fde047;border:1px solid rgba(250,204,21,.4)}
  footer{text-align:center;color:#64748b;font-family:ui-monospace,Menlo,monospace;font-size:11.5px;margin-top:20px}
</style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>envguard Security Audit Report — ${escapeHtml(projectName)}</h1>
      <div class="meta">envguard v${escapeHtml(version)} · CYBERPSYCHOSIS EDITION · Generated ${escapeHtml(generatedAt)} · Scanned ${result.scannedFiles} file(s) in ${result.durationMs}ms</div>
      <div class="kpis">
        <div class="kpi"><span class="meta">TOTAL FINDINGS</span><b>${result.findings.length}</b></div>
        <div class="kpi"><span class="meta">CRITICAL</span><b style="color:#ff5c8d">${critical}</b></div>
        <div class="kpi"><span class="meta">HIGH</span><b style="color:#c4b5fd">${high}</b></div>
        <div class="kpi"><span class="meta">MEDIUM</span><b style="color:#fde047">${medium}</b></div>
      </div>
    </div>
    <div class="card">
      <table>
        <thead><tr><th>Severity</th><th>Rule</th><th>Description &amp; Remediation</th><th>Location</th><th>Redacted Match</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <footer>CYBERPSYCHOSIS SIGNATURE · Crafted by cyberpsychodev · Zero-Dependency Security Engine</footer>
  </div>
</body>
</html>`;
}
