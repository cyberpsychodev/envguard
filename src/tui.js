/**
 * Zero-dependency interactive Terminal TUI (`envguard tui`).
 * Cyberpsychosis ANSI HUD directly in the terminal with keyboard navigation.
 */

import { buildDashboardReport } from './ui.js';

const ESC = '\x1b[';
const ANSI = {
  clear: `${ESC}2J${ESC}H`,
  hideCursor: `${ESC}?25l`,
  showCursor: `${ESC}?25h`,
  reset: `${ESC}0m`,
  bold: `${ESC}1m`,
  dim: `${ESC}2m`,
  cyan: `${ESC}36m`,
  green: `${ESC}32m`,
  red: `${ESC}31m`,
  yellow: `${ESC}33m`,
  magenta: `${ESC}35m`,
  bgCyan: `${ESC}46m${ESC}30m`,
};

/**
 * Render a single static frame of the TUI (also testable in non-TTY mode).
 * @param {ReturnType<typeof buildDashboardReport>} report
 * @param {{ tab?: number, scroll?: number }} [state]
 */
export function renderTuiFrame(report, state = {}) {
  const tab = state.tab ?? 0;
  const scroll = state.scroll ?? 0;
  const tabs = ['1:Overview', '2:Secret Radar', '3:Env Drift', '4:Rules Arsenal'];
  const scoreColor = report.score >= 85 ? ANSI.green : report.score >= 60 ? ANSI.yellow : ANSI.red;
  const tier = report.score >= 85 ? 'SYNAPTIC STABLE' : report.score >= 60 ? 'NEURAL DRIFT' : 'CYBERPSYCHOSIS ALERT';

  const lines = [];
  lines.push(
    `${ANSI.bold}${ANSI.cyan}╔══════════════════════════════════════════════════════════════════════════╗${ANSI.reset}`
  );
  lines.push(
    `${ANSI.bold}${ANSI.cyan}║${ANSI.reset} ${ANSI.bold}envguard v${report.meta.version}${ANSI.reset} ${ANSI.magenta}// CYBERPSYCHOSIS TUI${ANSI.reset}  ${ANSI.dim}(${report.meta.projectName})${ANSI.reset}`
  );
  lines.push(
    `${ANSI.bold}${ANSI.cyan}╚══════════════════════════════════════════════════════════════════════════╝${ANSI.reset}`
  );

  const navLine = tabs
    .map((label, idx) => (idx === tab ? `${ANSI.bgCyan}${ANSI.bold} ${label} ${ANSI.reset}` : `${ANSI.dim} ${label} ${ANSI.reset}`))
    .join('  ');
  lines.push(`  ${navLine}`);
  lines.push('');

  if (tab === 0) {
    lines.push(`  ${ANSI.bold}Neural Security Index:${ANSI.reset} ${scoreColor}${ANSI.bold}${report.score}/100 (${tier})${ANSI.reset}`);
    lines.push(`  ${ANSI.bold}Secret Leaks Found   :${ANSI.reset} ${report.scan.findings.length > 0 ? ANSI.red : ANSI.green}${report.scan.findings.length}${ANSI.reset} ${ANSI.dim}(${report.scan.scannedFiles} files in ${report.scan.durationMs}ms)${ANSI.reset}`);
    lines.push(`  ${ANSI.bold}Env Drift Issues     :${ANSI.reset} ${report.check.issues.length > 0 ? ANSI.yellow : ANSI.green}${report.check.issues.length}${ANSI.reset} ${ANSI.dim}(${report.check.totalKeys} keys audited)${ANSI.reset}`);
    lines.push(`  ${ANSI.bold}Typed Env Keys       :${ANSI.reset} ${ANSI.cyan}${report.types.keyCount}${ANSI.reset} ${ANSI.dim}(${report.types.sources.join(', ') || 'none'})${ANSI.reset}`);
    lines.push(`  ${ANSI.bold}Active Rules Arsenal :${ANSI.reset} ${ANSI.magenta}${report.rules.length}${ANSI.reset}`);
  } else if (tab === 1) {
    const items = report.scan.findings.slice(scroll, scroll + 10);
    if (items.length === 0) {
      lines.push(`  ${ANSI.green}✔ Zero secret leaks detected.${ANSI.reset}`);
    } else {
      for (const f of items) {
        const col = f.severity === 'critical' ? ANSI.red : f.severity === 'high' ? ANSI.magenta : ANSI.yellow;
        lines.push(`  ${col}${f.severity.toUpperCase().padEnd(8)}${ANSI.reset} ${ANSI.bold}${f.ruleName}${ANSI.reset} ${ANSI.dim}[${f.ruleId}]${ANSI.reset}`);
        lines.push(`           ${ANSI.cyan}${f.file}:${f.line}:${f.column}${ANSI.reset}  ${ANSI.dim}${f.redactedMatch}${ANSI.reset}`);
      }
    }
  } else if (tab === 2) {
    const items = report.check.issues.slice(scroll, scroll + 12);
    if (items.length === 0) {
      lines.push(`  ${ANSI.green}✔ Zero .env drift or schema violations.${ANSI.reset}`);
    } else {
      for (const i of items) {
        const col = i.severity === 'error' ? ANSI.red : ANSI.yellow;
        lines.push(`  ${col}${i.severity.toUpperCase().padEnd(7)}${ANSI.reset} ${ANSI.cyan}${i.key}${ANSI.reset}  ${i.message} ${ANSI.dim}[${i.code}]${ANSI.reset}`);
      }
    }
  } else if (tab === 3) {
    const items = report.rules.slice(scroll, scroll + 12);
    for (const r of items) {
      lines.push(`  ${ANSI.cyan}${r.id.padEnd(6)}${ANSI.reset} ${ANSI.bold}${r.name}${ANSI.reset} ${ANSI.dim}(${r.severity})${ANSI.reset}`);
    }
    lines.push(`  ${ANSI.dim}Showing ${scroll + 1}-${Math.min(report.rules.length, scroll + 12)} of ${report.rules.length} rules (↑/↓ to scroll)${ANSI.reset}`);
  }

  lines.push('');
  lines.push(`${ANSI.dim}  [1-4] Switch Tab  ·  [↑/↓ or j/k] Scroll  ·  [r] Rescan  ·  [q] Quit   — by cyberpsychodev${ANSI.reset}`);
  return lines.join('\n');
}

/**
 * Launch the interactive TUI loop.
 * @param {{ cwd?: string, version?: string }} [options]
 */
export function startTui(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  let report = buildDashboardReport({ cwd, version: options.version || '1.3.1' });
  const state = { tab: 0, scroll: 0 };

  // Non-TTY fallback: print one snapshot frame and exit cleanly
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    console.log(renderTuiFrame(report, state));
    return;
  }

  const draw = () => {
    process.stdout.write(ANSI.clear + renderTuiFrame(report, state) + '\n');
  };

  process.stdout.write(ANSI.hideCursor);
  process.stdin.setRawMode(true);
  process.stdin.resume();
  process.stdin.setEncoding('utf8');

  const cleanup = () => {
    process.stdin.setRawMode(false);
    process.stdin.pause();
    process.stdout.write(ANSI.showCursor + '\n');
    process.exit(0);
  };

  draw();

  process.stdin.on('data', (key) => {
    if (key === '\u0003' || key === 'q' || key === 'Q') {
      cleanup();
    } else if (key === '1' || key === '2' || key === '3' || key === '4') {
      state.tab = Number(key) - 1;
      state.scroll = 0;
      draw();
    } else if (key === 'r' || key === 'R') {
      report = buildDashboardReport({ cwd, version: options.version || '1.3.1' });
      draw();
    } else if (key === '\x1b[B' || key === 'j') {
      state.scroll++;
      draw();
    } else if (key === '\x1b[A' || key === 'k') {
      state.scroll = Math.max(0, state.scroll - 1);
      draw();
    }
  });
}
