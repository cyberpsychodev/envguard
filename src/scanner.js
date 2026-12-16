/**
 * High-precision secret leak scanner combining curated provider signatures
 * with Shannon entropy analysis for generic secret assignments.
 */

import fs from 'node:fs';
import path from 'node:path';
import { analyzeEntropy, redactSecret } from './entropy.js';
import { loadIgnoreMatcher } from './ignore.js';
import { loadScanCache, saveScanCache, buildCacheKey } from './cache.js';
import { loadBaseline, filterWithBaseline } from './baseline.js';

/**
 * @typedef {Object} SecretRule
 * @property {string} id
 * @property {string} name
 * @property {'critical' | 'high' | 'medium'} severity
 * @property {RegExp} regex
 * @property {string} remediation
 */

/** @type {SecretRule[]} */
export const SECRET_RULES = [
  {
    id: 'EG001',
    name: 'AWS Access Key ID',
    severity: 'critical',
    regex: /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/g,
    remediation: 'Revoke the IAM key immediately in AWS Console and use IAM roles or environment variables.',
  },
  {
    id: 'EG002',
    name: 'GitHub Personal Access Token',
    severity: 'critical',
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b/g,
    remediation: 'Revoke the token at GitHub Settings > Developer settings > Personal access tokens.',
  },
  {
    id: 'EG003',
    name: 'GitHub Fine-Grained PAT',
    severity: 'critical',
    regex: /\b(github_pat_[A-Za-z0-9_]{22}_[A-Za-z0-9_]{59})\b/g,
    remediation: 'Revoke the fine-grained token in GitHub Settings and load it via secrets manager.',
  },
  {
    id: 'EG004',
    name: 'OpenAI API Key',
    severity: 'critical',
    regex: /\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,})\b/g,
    remediation: 'Rotate the key in the OpenAI dashboard and inject it via OPENAI_API_KEY.',
  },
  {
    id: 'EG005',
    name: 'Anthropic API Key',
    severity: 'critical',
    regex: /\b(sk-ant-api03-[A-Za-z0-9_-]{40,})\b/g,
    remediation: 'Rotate the key in the Anthropic Console and inject it via ANTHROPIC_API_KEY.',
  },
  {
    id: 'EG006',
    name: 'Stripe Live Secret Key',
    severity: 'critical',
    regex: /\b((?:sk|rk)_live_[A-Za-z0-9]{24,})\b/g,
    remediation: 'Roll the live key in Stripe Dashboard immediately and store it in a secret manager.',
  },
  {
    id: 'EG007',
    name: 'Google / Firebase API Key',
    severity: 'high',
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    remediation: 'Restrict or regenerate the API key in Google Cloud Console.',
  },
  {
    id: 'EG008',
    name: 'Slack Token',
    severity: 'high',
    regex: /\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,})\b/g,
    remediation: 'Revoke the Slack OAuth token in your Slack App settings.',
  },
  {
    id: 'EG009',
    name: 'Slack Incoming Webhook URL',
    severity: 'medium',
    regex: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,})/g,
    remediation: 'Rotate the Slack webhook URL and load it from environment variables.',
  },
  {
    id: 'EG010',
    name: 'Private Key PEM Block',
    severity: 'critical',
    regex: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)/g,
    remediation: 'Remove private keys from source control and rotate the compromised key pair.',
  },
  {
    id: 'EG011',
    name: 'Database Connection URI with Credentials',
    severity: 'critical',
    regex: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s'"`]+:[^@\s'"`]{4,}@[^\s'"`]+)/gi,
    remediation: 'Move database credentials to DATABASE_URL in .env and rotate the database password.',
  },
  {
    id: 'EG012',
    name: 'JSON Web Token (JWT)',
    severity: 'high',
    regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
    remediation: 'Never commit signed JWTs to source code; generate them dynamically at runtime.',
  },
  {
    id: 'EG013',
    name: 'SendGrid API Key',
    severity: 'high',
    regex: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g,
    remediation: 'Delete and recreate the SendGrid API key in SendGrid Settings.',
  },
  {
    id: 'EG014',
    name: 'npm Access Token',
    severity: 'critical',
    regex: /\b(npm_[A-Za-z0-9]{36})\b/g,
    remediation: 'Revoke the npm token via `npm token revoke` immediately.',
  },
  {
    id: 'EG015',
    name: 'PyPI API Token',
    severity: 'critical',
    regex: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b/g,
    remediation: 'Revoke the PyPI API token in your PyPI account settings.',
  },
  {
    id: 'EG016',
    name: 'Twilio Account/Auth Secret',
    severity: 'high',
    regex: /\b(SK[0-9a-fA-F]{32})\b/g,
    remediation: 'Revoke the Twilio API key in the Twilio Console.',
  },
  {
    id: 'EG017',
    name: 'Discord Bot Token',
    severity: 'critical',
    regex: /\b([MN][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38})\b/g,
    remediation: 'Reset the bot token immediately in the Discord Developer Portal.',
  },
  {
    id: 'EG018',
    name: 'Telegram Bot API Token',
    severity: 'high',
    regex: /\b([0-9]{8,10}:AA[A-Za-z0-9_-]{33})\b/g,
    remediation: 'Revoke the bot token via @BotFather (/revoke) and store it in TELEGRAM_BOT_TOKEN.',
  },
  {
    id: 'EG019',
    name: 'Hugging Face Access Token',
    severity: 'high',
    regex: /\b(hf_[A-Za-z0-9]{34,40})\b/g,
    remediation: 'Revoke the Hugging Face token in Account Settings > Access Tokens.',
  },
  {
    id: 'EG020',
    name: 'Linear API Key',
    severity: 'high',
    regex: /\b(lin_api_[A-Za-z0-9]{32,48})\b/g,
    remediation: 'Revoke the Linear personal API key in Linear Settings > API.',
  },
  {
    id: 'EG021',
    name: 'PlanetScale Database Password',
    severity: 'critical',
    regex: /\b(pscale_pw_[A-Za-z0-9_-]{32,64})\b/g,
    remediation: 'Delete the PlanetScale branch password and issue a new one via environment variables.',
  },
  {
    id: 'EG022',
    name: 'Mailgun Private API Key',
    severity: 'high',
    regex: /\b(key-[0-9a-f]{32})\b/g,
    remediation: 'Rotate the Mailgun API key in the Mailgun dashboard.',
  },
  {
    id: 'EG023',
    name: 'Azure Storage Account Connection String',
    severity: 'critical',
    regex: /(DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,};)/g,
    remediation: 'Regenerate the Azure Storage Account key and switch to Managed Identity or Key Vault.',
  },
  {
    id: 'EG024',
    name: 'Vercel Access Token',
    severity: 'high',
    regex: /\b(vcp_[A-Za-z0-9]{24,64})\b/g,
    remediation: 'Revoke the token in Vercel Account Settings > Tokens.',
  },
  {
    id: 'EG025',
    name: 'Cloudflare API Token',
    severity: 'high',
    regex: /\b(cf_[A-Za-z0-9_-]{32,64})\b/g,
    remediation: 'Roll the Cloudflare API token in the Cloudflare Dashboard.',
  },
  {
    id: 'EG026',
    name: 'Supabase Service Role Key',
    severity: 'critical',
    regex: /\b(sbp_[a-f0-9]{40})\b/g,
    remediation: 'Rotate the Supabase personal/service token immediately in Supabase Dashboard.',
  },
];

// Single-pass literal-prefix fast pre-filter covering all 26 built-in signatures + generic secret keywords.
// Allows skipping clean files (99%+ of codebases) without splitting lines or running 26 regexes per line.
const FAST_PREFIX_REGEX =
  /(?:AKIA|ASIA|ABIA|ACCA|gh[pousr]_|github_pat_|sk-|rk_live_|AIza|xox[baprs]-|hooks\.slack\.com|PRIVATE KEY-----|eyJ|SG\.|npm_|pypi-AgEI|SK[0-9a-fA-F]{8}|:AA|hf_|lin_api_|pscale_pw_|key-[0-9a-f]{8}|AccountKey=|vcp_|cf_|sbp_|(?:postgres|mysql|mongodb|redis|amqp)[a-z+]*:\/\/|\b[A-Za-z0-9_]*(?:secret|token|api[-_]?key|private[-_]?key|access[-_]?key|auth[-_]?key|password|passwd|credential))/i;

const GENERIC_ASSIGNMENT_REGEX =
  /\b([A-Za-z0-9_]*(?:secret|token|api[-_]?key|private[-_]?key|access[-_]?key|auth[-_]?key|password|passwd|credential)[A-Za-z0-9_]*)\s*[:=]\s*['"`]([^'"`\r\n]{16,256})['"`]/gi;

export const DEFAULT_IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  '.svelte-kit',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  'vendor',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg',
  '.pdf', '.zip', '.tar', '.gz', '.7z', '.rar',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.mp3', '.mp4', '.wav', '.avi', '.mov',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm',
  '.db', '.sqlite', '.sqlite3',
]);

const IGNORED_FILENAMES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'Cargo.lock',
  'poetry.lock',
  'composer.lock',
]);

/**
 * @typedef {Object} ScanFinding
 * @property {string} ruleId
 * @property {string} ruleName
 * @property {'critical' | 'high' | 'medium'} severity
 * @property {string} file
 * @property {number} line
 * @property {number} column
 * @property {string} redactedMatch
 * @property {number | null} entropy
 * @property {string} remediation
 */

/**
 * Load user-defined `customRules` from `envguard.json`.
 * @param {string} rootDir
 * @param {string} [schemaFile]
 * @returns {SecretRule[]}
 */
export function loadCustomRules(rootDir, schemaFile = 'envguard.json') {
  const full = path.resolve(rootDir, schemaFile || 'envguard.json');
  if (!fs.existsSync(full)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(full, 'utf8'));
    if (!Array.isArray(parsed.customRules)) return [];
    /** @type {SecretRule[]} */
    const out = [];
    for (const r of parsed.customRules) {
      if (!r || !r.id || !r.name || !r.pattern) continue;
      out.push({
        id: String(r.id),
        name: String(r.name),
        severity: ['critical', 'high', 'medium'].includes(r.severity) ? r.severity : 'high',
        regex: new RegExp(r.pattern, r.flags || 'g'),
        remediation: String(r.remediation || 'Move this secret to environment variables and rotate it.'),
      });
    }
    return out;
  } catch {
    return [];
  }
}

/**
 * Scan raw text content for leaked secrets.
 * @param {string} content
 * @param {string} filePath
 * @param {{ minEntropy?: number, customRules?: SecretRule[] }} [options]
 * @returns {ScanFinding[]}
 */
export function scanContent(content, filePath, options = {}) {
  /** @type {ScanFinding[]} */
  const findings = [];
  const hasCustom = Boolean(options.customRules && options.customRules.length > 0);

  // Ultra-fast whole-buffer pre-filter: if no provider prefix or secret keyword exists, return immediately!
  if (!hasCustom && !FAST_PREFIX_REGEX.test(content)) {
    return findings;
  }

  const allRules = hasCustom ? [...SECRET_RULES, ...options.customRules] : SECRET_RULES;
  const lines = content.replace(/\r\n/g, '\n').split('\n');

  // File-level suppression directive in first 10 lines
  if (lines.slice(0, 10).some((l) => /envguard-ignore-file/i.test(l))) {
    return findings;
  }

  const seenOnLine = new Set();
  let skipNextLine = false;

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const line = lines[i];

    if (skipNextLine) {
      skipNextLine = false;
      continue;
    }

    if (/envguard-ignore-next-line/i.test(line)) {
      skipNextLine = true;
      continue;
    }

    // Inline suppression support
    if (/envguard-ignore/i.test(line)) {
      continue;
    }

    // Per-line fast-path skip when no custom rules are active
    if (!hasCustom && !FAST_PREFIX_REGEX.test(line)) {
      continue;
    }

    seenOnLine.clear();

    // 1. Known high-precision provider rules + customRules
    for (const rule of allRules) {
      rule.regex.lastIndex = 0;
      let match;
      while ((match = rule.regex.exec(line)) !== null) {
        const token = match[1] || match[0];

        // Skip obvious placeholder database credentials (e.g., user:password@localhost)
        if (rule.id === 'EG011' && /:(\<[^>]+\>|password|passwd|pass|changeme|example|your_password)@/i.test(token)) {
          continue;
        }

        const col = match.index + 1;
        seenOnLine.add(token);
        findings.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          file: filePath,
          line: lineNum,
          column: col,
          redactedMatch: redactSecret(token),
          entropy: null,
          remediation: rule.remediation,
        });
      }
    }

    // 2. Generic high-entropy secret assignment detector
    GENERIC_ASSIGNMENT_REGEX.lastIndex = 0;
    let genericMatch;
    while ((genericMatch = GENERIC_ASSIGNMENT_REGEX.exec(line)) !== null) {
      const value = genericMatch[2];
      if (seenOnLine.has(value)) continue;

      // Skip obvious template interpolations or env references
      if (/^\$\{.*\}$/.test(value) || value.includes('process.env')) continue;

      const { isHighEntropy, entropy } = analyzeEntropy(value, {
        minEntropy: options.minEntropy ?? 4.0,
        minLength: 16,
      });

      if (isHighEntropy) {
        findings.push({
          ruleId: 'EG100',
          ruleName: `High-Entropy Secret Assignment (${genericMatch[1]})`,
          severity: 'high',
          file: filePath,
          line: lineNum,
          column: genericMatch.index + 1,
          redactedMatch: redactSecret(value),
          entropy,
          remediation: 'Move this high-entropy credential to environment variables and rotate it if already committed.',
        });
      }
    }
  }

  return findings;
}

/**
 * Recursively collect scannable files in a directory.
 * @param {string} rootDir
 * @param {{ includeEnv?: boolean, maxFileSizeBytes?: number, ignoreDirs?: Set<string> }} [options]
 * @returns {string[]}
 */
export function collectFiles(rootDir, options = {}) {
  const includeEnv = options.includeEnv ?? false;
  const maxFileSizeBytes = options.maxFileSizeBytes ?? 20 * 1024 * 1024;
  const ignoreDirs = options.ignoreDirs ?? DEFAULT_IGNORE_DIRS;
  const ignoreMatcher = options.useIgnoreFiles === false ? null : loadIgnoreMatcher(rootDir);
  /** @type {string[]} */
  const results = [];

  function walk(currentDir) {
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      const relPosix = path.relative(rootDir, fullPath).replace(/\\/g, '/');

      if (entry.isDirectory()) {
        if (ignoreDirs.has(entry.name)) continue;
        if (ignoreMatcher && ignoreMatcher.isIgnored(relPosix, true)) continue;
        walk(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;
      if (IGNORED_FILENAMES.has(entry.name)) continue;
      if (ignoreMatcher && ignoreMatcher.isIgnored(relPosix, false)) continue;

      // Skip local .env files unless explicitly requested (they are supposed to hold secrets!)
      if (!includeEnv && /^\.env(?:\.(?!example$|sample$|template$).*)?$/i.test(entry.name)) {
        continue;
      }

      const ext = path.extname(entry.name).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext)) continue;

      try {
        const stat = fs.statSync(fullPath);
        if (stat.size === 0 || stat.size > maxFileSizeBytes) continue;
      } catch {
        continue;
      }

      results.push(fullPath);
    }
  }

  walk(rootDir);
  return results;
}

/**
 * Constant-memory streaming chunked scanner for large files (> 512 KB, up to 50 MB).
 * Reads 64 KB chunks with line boundary preservation so secrets spanning chunk edges are never missed.
 * @param {string} absPath
 * @param {string} relPath
 * @param {{ minEntropy?: number, customRules?: SecretRule[] }} [options]
 * @returns {ScanFinding[]}
 */
export function scanLargeFile(absPath, relPath, options = {}) {
  const CHUNK_SIZE = 64 * 1024;
  const buf = Buffer.allocUnsafe(CHUNK_SIZE);
  const findings = [];
  let fd;
  try {
    fd = fs.openSync(absPath, 'r');
    let leftover = '';
    let lineOffset = 0;
    let firstChunk = true;

    while (true) {
      const bytesRead = fs.readSync(fd, buf, 0, CHUNK_SIZE, null);
      if (bytesRead === 0) break;
      const slice = buf.subarray(0, bytesRead);
      if (firstChunk && slice.includes(0)) return []; // binary guard
      firstChunk = false;

      const text = leftover + slice.toString('utf8');
      const lastNewline = text.lastIndexOf('\n');
      const processable = lastNewline === -1 ? '' : text.slice(0, lastNewline);
      leftover = lastNewline === -1 ? text : text.slice(lastNewline + 1);

      if (processable) {
        const chunkFindings = scanContent(processable, relPath, options);
        for (const f of chunkFindings) {
          f.line += lineOffset;
          findings.push(f);
        }
        for (let k = 0; k < processable.length; k++) {
          if (processable.charCodeAt(k) === 10) lineOffset++;
        }
        lineOffset++;
      }
    }

    if (leftover) {
      const tailFindings = scanContent(leftover, relPath, options);
      for (const f of tailFindings) {
        f.line += lineOffset;
        findings.push(f);
      }
    }
  } catch {
    return [];
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  return findings;
}

/**
 * Smart file scanner: uses fast sync read for normal files and O(1) streaming for large files.
 * @param {string} absPath
 * @param {string} rootDir
 * @param {{ minEntropy?: number, customRules?: SecretRule[] }} [options]
 */
export function scanFileSmart(absPath, rootDir, options = {}) {
  const relPath = path.relative(rootDir, absPath).replace(/\\/g, '/');
  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return [];
  }
  if (stat.size > 512 * 1024) {
    return scanLargeFile(absPath, relPath, options);
  }
  let content;
  try {
    content = fs.readFileSync(absPath, 'utf8');
  } catch {
    return [];
  }
  if (content.includes('\u0000')) return [];
  return scanContent(content, relPath, options);
}

/**
 * Scan a directory recursively for leaked secrets (supports incremental cache, streaming, and baseline).
 * @param {string} rootDir
 * @param {{ includeEnv?: boolean, minEntropy?: number, schemaFile?: string, cache?: boolean, baseline?: boolean, maxFileSizeBytes?: number }} [options]
 */
export function scanDirectory(rootDir, options = {}) {
  const start = performance.now();
  const files = collectFiles(rootDir, {
    ...options,
    maxFileSizeBytes: options.maxFileSizeBytes ?? 20 * 1024 * 1024,
  });
  const customRules = options.customRules ?? loadCustomRules(rootDir, options.schemaFile);
  const ruleCount = SECRET_RULES.length + customRules.length;
  const cache = options.cache ? loadScanCache(rootDir) : null;
  let cacheHits = 0;

  /** @type {ScanFinding[]} */
  const rawFindings = [];

  for (const absPath of files) {
    const relPath = path.relative(rootDir, absPath).replace(/\\/g, '/');
    if (cache) {
      try {
        const stat = fs.statSync(absPath);
        const key = buildCacheKey(stat, ruleCount);
        const cached = cache.entries[relPath];
        if (cached && cached.key === key) {
          cacheHits++;
          rawFindings.push(...cached.findings);
          continue;
        }
        const fileFindings = scanFileSmart(absPath, rootDir, { ...options, customRules });
        cache.entries[relPath] = { key, findings: fileFindings };
        rawFindings.push(...fileFindings);
        continue;
      } catch {
        continue;
      }
    }

    rawFindings.push(...scanFileSmart(absPath, rootDir, { ...options, customRules }));
  }

  if (cache) {
    saveScanCache(cache);
  }

  const baselineObj = options.baseline ? loadBaseline(rootDir) : null;
  const { active, suppressedCount } = filterWithBaseline(rawFindings, baselineObj);

  return {
    scannedFiles: files.length,
    cacheHits,
    suppressedByBaseline: suppressedCount,
    findings: active,
    durationMs: Number((performance.now() - start).toFixed(1)),
  };
}
