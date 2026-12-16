/**
 * Zero-dependency .gitignore / .envguardignore glob matcher.
 */

import fs from 'node:fs';
import path from 'node:path';

/**
 * Convert a gitignore-style glob pattern to a RegExp.
 * @param {string} rawPattern
 * @returns {{ regex: RegExp, negated: boolean, dirOnly: boolean } | null}
 */
function compilePattern(rawPattern) {
  let pattern = rawPattern.trim();
  if (!pattern || pattern.startsWith('#')) return null;

  let negated = false;
  if (pattern.startsWith('!')) {
    negated = true;
    pattern = pattern.slice(1).trim();
    if (!pattern) return null;
  }

  let dirOnly = false;
  if (pattern.endsWith('/')) {
    dirOnly = true;
    pattern = pattern.slice(0, -1);
  }

  const anchored = pattern.startsWith('/');
  if (anchored) pattern = pattern.slice(1);

  const hasSlash = pattern.includes('/');

  // Escape regex special chars except * and ?
  let re = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  re = re.replace(/\*\*\//g, '(?:.+/)?');
  re = re.replace(/\*\*/g, '.*');
  re = re.replace(/\*/g, '[^/]*');
  re = re.replace(/\?/g, '[^/]');

  const prefix = anchored || hasSlash ? '^' : '(?:^|/)';
  const suffix = dirOnly ? '(?:/|$)' : '(?:/.*|$)';

  return {
    regex: new RegExp(`${prefix}${re}${suffix}`),
    negated,
    dirOnly,
  };
}

/**
 * Create an ignore matcher from `.gitignore` and `.envguardignore` in `rootDir`.
 * @param {string} rootDir
 * @param {string[]} [extraPatterns]
 */
export function loadIgnoreMatcher(rootDir, extraPatterns = []) {
  const rules = [];
  const files = ['.gitignore', '.envguardignore'];

  for (const name of files) {
    const full = path.join(rootDir, name);
    if (!fs.existsSync(full)) continue;
    try {
      const content = fs.readFileSync(full, 'utf8');
      for (const line of content.replace(/\r\n/g, '\n').split('\n')) {
        const compiled = compilePattern(line);
        if (compiled) rules.push(compiled);
      }
    } catch {
      // ignore unreadable ignore-files
    }
  }

  for (const p of extraPatterns) {
    const compiled = compilePattern(p);
    if (compiled) rules.push(compiled);
  }

  /**
   * Check whether a relative POSIX path should be ignored.
   * @param {string} relPosixPath
   * @param {boolean} [isDir]
   * @returns {boolean}
   */
  function isIgnored(relPosixPath, isDir = false) {
    const normalized = relPosixPath.replace(/\\/g, '/').replace(/^\.\//, '');
    let ignored = false;
    for (const rule of rules) {
      if (rule.dirOnly && !isDir && !normalized.includes('/')) continue;
      if (rule.regex.test(normalized)) {
        ignored = !rule.negated;
      }
    }
    return ignored;
  }

  return { isIgnored, ruleCount: rules.length };
}
