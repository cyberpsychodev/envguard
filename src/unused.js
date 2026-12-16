/**
 * Unused (dead) & undeclared environment variable detector (`envguard unused`).
 * Cross-references keys declared in .env / .env.example against source code references.
 */

import fs from 'node:fs';
import path from 'node:path';
import { parseEnv } from './parser.js';
import { collectFiles } from './scanner.js';

const ENV_REF_PATTERNS = [
  /\bprocess\.env\.([A-Z][A-Z0-9_]{1,})\b/g,
  /\bprocess\.env\[['"]([A-Z][A-Z0-9_]{1,})['"]\]/g,
  /\bimport\.meta\.env\.([A-Z][A-Z0-9_]{1,})\b/g,
  /\bDeno\.env\.get\(['"]([A-Z][A-Z0-9_]{1,})['"]\)/g,
  /\bos\.environ(?:\.get)?[\[(]['"]([A-Z][A-Z0-9_]{1,})['"][\])]/g,
  /\bos\.getenv\(['"]([A-Z][A-Z0-9_]{1,})['"]\)/g,
];

const BUILTIN_RUNTIME_KEYS = new Set([
  'NODE_ENV',
  'NO_COLOR',
  'FORCE_COLOR',
  'PATH',
  'HOME',
  'USER',
  'PWD',
  'CI',
  'DEBUG',
  'TZ',
]);

/**
 * Extract all env variable references across source files in `rootDir`.
 * @param {string} rootDir
 * @returns {{ references: Map<string, string[]>, scannedFiles: number }}
 */
export function extractEnvReferences(rootDir) {
  const files = collectFiles(rootDir, { includeEnv: false });
  /** @type {Map<string, Set<string>>} */
  const refs = new Map();

  for (const absPath of files) {
    const ext = path.extname(absPath).toLowerCase();
    if (['.md', '.json', '.yml', '.yaml', '.txt', '.svg', '.lock'].includes(ext)) continue;
    if (/^\.env/i.test(path.basename(absPath))) continue;

    let content;
    try {
      content = fs.readFileSync(absPath, 'utf8');
    } catch {
      continue;
    }
    if (content.includes('\u0000')) continue;

    const rel = path.relative(rootDir, absPath).replace(/\\/g, '/');
    for (const re of ENV_REF_PATTERNS) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(content)) !== null) {
        const key = m[1];
        if (!refs.has(key)) refs.set(key, new Set());
        refs.get(key).add(rel);
      }
    }
  }

  /** @type {Map<string, string[]>} */
  const out = new Map();
  for (const [k, set] of refs) out.set(k, Array.from(set));
  return { references: out, scannedFiles: files.length };
}

/**
 * Detect declared-but-unused env keys and used-but-undeclared env keys.
 * @param {{ cwd?: string, envFile?: string, exampleFile?: string }} [options]
 */
export function detectUnusedEnv(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const examplePath = path.resolve(cwd, options.exampleFile ?? '.env.example');
  const envPath = path.resolve(cwd, options.envFile ?? '.env');

  const sourcePath = fs.existsSync(examplePath) ? examplePath : fs.existsSync(envPath) ? envPath : null;
  if (!sourcePath) {
    throw new Error(`No .env.example or .env file found in ${cwd}`);
  }

  const declared = parseEnv(fs.readFileSync(sourcePath, 'utf8'));
  const { references, scannedFiles } = extractEnvReferences(cwd);

  const unused = [];
  const used = [];
  for (const key of declared.order) {
    if (references.has(key)) {
      used.push({ key, files: references.get(key) });
    } else {
      unused.push({ key, line: declared.entries.get(key).line });
    }
  }

  const undeclared = [];
  for (const [key, files] of references) {
    if (!declared.entries.has(key) && !BUILTIN_RUNTIME_KEYS.has(key)) {
      undeclared.push({ key, files });
    }
  }

  return {
    sourceFile: path.relative(cwd, sourcePath) || path.basename(sourcePath),
    scannedFiles,
    declaredCount: declared.order.length,
    used,
    unused,
    undeclared,
  };
}
