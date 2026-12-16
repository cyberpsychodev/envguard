/**
 * Environment diff engine (`envguard diff <fileA> <fileB>`).
 * Compares two .env files with automatic secret redaction by default.
 */

import fs from 'node:fs';
import path from 'node:path';
import { parseEnv } from './parser.js';
import { redactSecret } from './entropy.js';

const SENSITIVE_KEY = /(secret|token|key|password|passwd|pwd|auth|private|credential|jwt|dsn|cookie|salt)/i;

function maskIfNeeded(key, value, reveal) {
  if (reveal) return value;
  if (!value) return '""';
  if (SENSITIVE_KEY.test(key) || value.length > 18) {
    return redactSecret(value);
  }
  return value;
}

/**
 * Compare two .env files and classify keys as added, removed, changed, or unchanged.
 * @param {string} fileA
 * @param {string} fileB
 * @param {{ cwd?: string, reveal?: boolean }} [options]
 */
export function diffEnvFiles(fileA, fileB, options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const reveal = options.reveal ?? false;

  const pathA = path.resolve(cwd, fileA);
  const pathB = path.resolve(cwd, fileB);

  if (!fs.existsSync(pathA)) throw new Error(`File not found: ${pathA}`);
  if (!fs.existsSync(pathB)) throw new Error(`File not found: ${pathB}`);

  const a = parseEnv(fs.readFileSync(pathA, 'utf8'));
  const b = parseEnv(fs.readFileSync(pathB, 'utf8'));

  const allKeys = new Set([...a.order, ...b.order]);
  /** @type {Array<{ key: string, value: string }>} */
  const added = [];
  /** @type {Array<{ key: string, value: string }>} */
  const removed = [];
  /** @type {Array<{ key: string, from: string, to: string }>} */
  const changed = [];
  /** @type {string[]} */
  const unchanged = [];

  for (const key of allKeys) {
    const inA = a.entries.get(key);
    const inB = b.entries.get(key);

    if (!inA && inB) {
      added.push({ key, value: maskIfNeeded(key, inB.value, reveal) });
    } else if (inA && !inB) {
      removed.push({ key, value: maskIfNeeded(key, inA.value, reveal) });
    } else if (inA && inB) {
      if (inA.value !== inB.value) {
        changed.push({
          key,
          from: maskIfNeeded(key, inA.value, reveal),
          to: maskIfNeeded(key, inB.value, reveal),
        });
      } else {
        unchanged.push(key);
      }
    }
  }

  return {
    fileA: path.relative(cwd, pathA) || fileA,
    fileB: path.relative(cwd, pathB) || fileB,
    added,
    removed,
    changed,
    unchanged,
    hasDifferences: added.length > 0 || removed.length > 0 || changed.length > 0,
  };
}
