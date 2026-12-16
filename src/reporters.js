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
