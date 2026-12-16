/**
 * Git Commit History Secret Scanner (`envguard scan --git-history`).
 * Audits historical commit diffs to detect secrets that were committed and later deleted.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { scanContent, loadCustomRules } from './scanner.js';

function resolveGitBinary() {
  const candidates = [
    'git',
    'C:\\Program Files\\Git\\cmd\\git.exe',
    'C:\\Program Files (x86)\\Git\\cmd\\git.exe',
  ];
  for (const bin of candidates) {
    if (bin === 'git') return bin;
    if (fs.existsSync(bin)) return bin;
  }
  return 'git';
}

/**
 * Scan git commit history patches for leaked secrets.
 * @param {string} rootDir
 * @param {{ maxCommits?: number, minEntropy?: number, schemaFile?: string }} [options]
 */
export function scanGitHistory(rootDir, options = {}) {
  const start = performance.now();
  const maxCommits = options.maxCommits ?? 50;
  const customRules = loadCustomRules(rootDir, options.schemaFile);

  let rawLog;
  try {
    rawLog = execFileSync(
      resolveGitBinary(),
      [
        'log',
        `-${maxCommits}`,
        '-p',
        '--no-color',
        '--pretty=format:===ENVGUARD_COMMIT===%H|%an|%ad',
        '--date=short',
      ],
      {
        cwd: rootDir,
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );
  } catch (err) {
    throw new Error(`Unable to read git history in ${rootDir}: ${err.message}`);
  }

  /** @type {Array<import('./scanner.js').ScanFinding & { commit: string, author: string, date: string }>} */
  const findings = [];
  const seenKey = new Set();

  let currentCommit = '';
  let currentAuthor = '';
  let currentDate = '';
  let currentFile = '';
  let currentLine = 0;
  let commitsScanned = 0;

  const lines = rawLog.replace(/\r\n/g, '\n').split('\n');

  for (const line of lines) {
    if (line.startsWith('===ENVGUARD_COMMIT===')) {
      const meta = line.slice('===ENVGUARD_COMMIT==='.length).split('|');
      currentCommit = (meta[0] || '').slice(0, 8);
      currentAuthor = meta[1] || 'unknown';
      currentDate = meta[2] || '';
      currentFile = '';
      commitsScanned++;
      continue;
    }

    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim();
      continue;
    }

    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (hunk) {
      currentLine = Number(hunk[1]) - 1;
      continue;
    }

    if (!currentFile || line.startsWith('---') || line.startsWith('+++')) continue;

    if (line.startsWith('+')) {
      currentLine++;
      const addedText = line.slice(1);
      const lineFindings = scanContent(addedText, currentFile, {
        minEntropy: options.minEntropy,
        customRules,
      });

      for (const f of lineFindings) {
        const dedup = `${currentCommit}:${f.file}:${f.ruleId}:${f.redactedMatch}`;
        if (seenKey.has(dedup)) continue;
        seenKey.add(dedup);
        findings.push({
          ...f,
          line: currentLine,
          commit: currentCommit,
          author: currentAuthor,
          date: currentDate,
        });
      }
    } else if (!line.startsWith('-')) {
      currentLine++;
    }
  }

  return {
    commitsScanned,
    findings,
    durationMs: Number((performance.now() - start).toFixed(1)),
  };
}

/**
 * Scan only staged Git changes (`git diff --cached`) in memory for <15ms pre-commit audits.
 * @param {string} rootDir
 * @param {{ minEntropy?: number, schemaFile?: string }} [options]
 */
export function scanStagedDiff(rootDir, options = {}) {
  const start = performance.now();
  const customRules = loadCustomRules(rootDir, options.schemaFile);

  let rawDiff;
  try {
    rawDiff = execFileSync(
      resolveGitBinary(),
      ['diff', '--cached', '-U0', '--no-color'],
      {
        cwd: rootDir,
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );
  } catch (err) {
    throw new Error(`Unable to read staged git diff in ${rootDir}: ${err.message}`);
  }

  const findings = [];
  let currentFile = '';
  let currentLine = 0;
  const touchedFiles = new Set();

  for (const line of rawDiff.replace(/\r\n/g, '\n').split('\n')) {
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim();
      touchedFiles.add(currentFile);
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (hunk) {
      currentLine = Number(hunk[1]) - 1;
      continue;
    }
    if (!currentFile || line.startsWith('---') || line.startsWith('+++')) continue;

    if (line.startsWith('+')) {
      currentLine++;
      const found = scanContent(line.slice(1), currentFile, {
        minEntropy: options.minEntropy,
        customRules,
      });
      for (const f of found) {
        findings.push({ ...f, line: currentLine });
      }
    }
  }

  return {
    scannedFiles: touchedFiles.size,
    stagedOnly: true,
    findings,
    durationMs: Number((performance.now() - start).toFixed(1)),
  };
}
