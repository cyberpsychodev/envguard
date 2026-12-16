/**
 * Incremental content-hash scan cache (`.envguard-cache.json`).
 * Skips unchanged files across repeat `scan` and `watch` executions.
 */

import fs from 'node:fs';
import path from 'node:path';

const CACHE_VERSION = 1;
const DEFAULT_CACHE_FILE = '.envguard-cache.json';

/**
 * Load an existing scan cache from disk.
 * @param {string} rootDir
 * @param {string} [cacheFile]
 */
export function loadScanCache(rootDir, cacheFile = DEFAULT_CACHE_FILE) {
  const fullPath = path.resolve(rootDir, cacheFile);
  if (!fs.existsSync(fullPath)) {
    return { path: fullPath, version: CACHE_VERSION, entries: {} };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
    if (parsed.version !== CACHE_VERSION || typeof parsed.entries !== 'object') {
      return { path: fullPath, version: CACHE_VERSION, entries: {} };
    }
    return { path: fullPath, version: CACHE_VERSION, entries: parsed.entries };
  } catch {
    return { path: fullPath, version: CACHE_VERSION, entries: {} };
  }
}

/**
 * Persist updated scan cache to disk.
 * @param {{ path: string, version: number, entries: Record<string, any> }} cache
 */
export function saveScanCache(cache) {
  try {
    fs.writeFileSync(
      cache.path,
      JSON.stringify({ version: cache.version, entries: cache.entries }, null, 2) + '\n',
      'utf8'
    );
  } catch {
    // Ignore read-only filesystems
  }
}

/**
 * Compute a lightweight file fingerprint key from stat metadata + rules signature.
 * @param {fs.Stats} stat
 * @param {number} ruleCount
 */
export function buildCacheKey(stat, ruleCount) {
  return `${Math.trunc(stat.mtimeMs)}:${stat.size}:${ruleCount}`;
}
