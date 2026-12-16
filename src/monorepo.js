/**
 * Monorepo multi-package `.env` auditor (`envguard check --monorepo`).
 * Discovers all workspace directories containing .env, .env.example, or envguard.json.
 */

import fs from 'node:fs';
import path from 'node:path';
import { checkEnv } from './validator.js';
import { DEFAULT_IGNORE_DIRS } from './scanner.js';

/**
 * Discover all subdirectories containing env config files.
 * @param {string} rootDir
 * @param {number} [maxDepth]
 * @returns {string[]}
 */
export function discoverEnvWorkspaces(rootDir, maxDepth = 4) {
  /** @type {string[]} */
  const dirs = [];

  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    const hasEnvMarker = entries.some(
      (e) => e.isFile() && (e.name === '.env' || e.name === '.env.example' || e.name === 'envguard.json')
    );
    if (hasEnvMarker) {
      dirs.push(dir);
    }

    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (DEFAULT_IGNORE_DIRS.has(entry.name)) continue;
      walk(path.join(dir, entry.name), depth + 1);
    }
  }

  walk(rootDir, 0);
  return dirs;
}

/**
 * Run `checkEnv` across every discovered workspace in a monorepo.
 * @param {{ cwd?: string, strict?: boolean, maxDepth?: number }} [options]
 */
export function checkMonorepo(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const workspaces = discoverEnvWorkspaces(cwd, options.maxDepth ?? 4);
  const results = workspaces.map((dir) => {
    const res = checkEnv({ cwd: dir, strict: options.strict });
    return {
      workspace: path.relative(cwd, dir).replace(/\\/g, '/') || '.',
      ...res,
    };
  });

  const totalIssues = results.reduce((sum, r) => sum + r.issues.length, 0);
  const failedCount = results.filter((r) => !r.ok).length;

  return {
    rootDir: cwd,
    workspaceCount: results.length,
    failedCount,
    totalIssues,
    ok: failedCount === 0,
    results,
  };
}
