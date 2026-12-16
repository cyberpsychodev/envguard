/**
 * Legacy Baseline Fingerprinting (`envguard baseline`).
 * Stores salted SHA-256 fingerprints of accepted legacy findings (never raw secrets)
 * so CI blocks ONLY newly introduced leaks.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const BASELINE_VERSION = 1;
export const DEFAULT_BASELINE_FILE = '.envguard-baseline.json';

/**
 * Compute a deterministic fingerprint for a finding without storing raw secrets.
 * @param {import('./scanner.js').ScanFinding} finding
 * @param {string} salt
 * @returns {string}
 */
export function fingerprintFinding(finding, salt) {
  return crypto
    .createHash('sha256')
    .update(`${salt}|${finding.ruleId}|${finding.file}|${finding.redactedMatch}`)
    .digest('hex')
    .slice(0, 24);
}

/**
 * Create or update a baseline file from current findings.
 * @param {string} rootDir
 * @param {import('./scanner.js').ScanFinding[]} findings
 * @param {string} [baselineFile]
 */
export function writeBaseline(rootDir, findings, baselineFile = DEFAULT_BASELINE_FILE) {
  const fullPath = path.resolve(rootDir, baselineFile);
  let salt = crypto.randomBytes(8).toString('hex');
  const existing = loadBaseline(rootDir, baselineFile);
  if (existing && existing.salt) salt = existing.salt;

  const set = new Set(existing ? existing.fingerprints : []);
  for (const f of findings) {
    set.add(fingerprintFinding(f, salt));
  }

  const payload = {
    version: BASELINE_VERSION,
    salt,
    updatedAt: new Date().toISOString(),
    count: set.size,
    fingerprints: Array.from(set),
  };

  fs.writeFileSync(fullPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  return { path: fullPath, count: set.size };
}

/**
 * Load an existing baseline file if present.
 * @param {string} rootDir
 * @param {string} [baselineFile]
 */
export function loadBaseline(rootDir, baselineFile = DEFAULT_BASELINE_FILE) {
  const fullPath = path.resolve(rootDir, baselineFile);
  if (!fs.existsSync(fullPath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
    if (parsed.version !== BASELINE_VERSION || !Array.isArray(parsed.fingerprints)) return null;
    return {
      path: fullPath,
      salt: String(parsed.salt || ''),
      fingerprints: new Set(parsed.fingerprints),
    };
  } catch {
    return null;
  }
}

/**
 * Filter out findings that are already recorded in the baseline.
 * @param {import('./scanner.js').ScanFinding[]} findings
 * @param {{ salt: string, fingerprints: Set<string> } | null} baseline
 */
export function filterWithBaseline(findings, baseline) {
  if (!baseline) return { active: findings, suppressedCount: 0 };
  const active = [];
  let suppressedCount = 0;
  for (const f of findings) {
    const fp = fingerprintFinding(f, baseline.salt);
    if (baseline.fingerprints.has(fp)) {
      suppressedCount++;
    } else {
      active.push(f);
    }
  }
  return { active, suppressedCount };
}
