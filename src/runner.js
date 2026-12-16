/**
 * Diskless In-RAM Secure Runner (`envguard run -- <cmd>`).
 * Loads `.env` OR decrypts `.env.enc` purely in memory (never touching disk),
 * validates against `envguard.json`, and spawns the target command with injected env vars.
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { parseEnv } from './parser.js';
import { decryptText } from './vault.js';
import { loadSchema } from './validator.js';

/**
 * Load and validate env variables in RAM from `.env` or encrypted `.env.enc`.
 * @param {{ cwd?: string, envFile?: string, vaultFile?: string, password?: string, schemaFile?: string }} [options]
 */
export function loadRuntimeEnvInMemory(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const vaultPath = options.vaultFile ? path.resolve(cwd, options.vaultFile) : path.resolve(cwd, '.env.enc');
  const envPath = path.resolve(cwd, options.envFile ?? '.env');

  let rawContent = '';
  let source = 'none';

  if (options.vaultFile || (!fs.existsSync(envPath) && fs.existsSync(vaultPath))) {
    if (!fs.existsSync(vaultPath)) {
      throw new Error(`Vault file not found: ${vaultPath}`);
    }
    const password = options.password || process.env.ENVGUARD_VAULT_KEY;
    if (!password) {
      throw new Error('Vault passphrase required (--password or ENVGUARD_VAULT_KEY) to run from .env.enc in RAM.');
    }
    rawContent = decryptText(fs.readFileSync(vaultPath, 'utf8'), password);
    source = `${path.basename(vaultPath)} (decrypted in RAM)`;
  } else if (fs.existsSync(envPath)) {
    rawContent = fs.readFileSync(envPath, 'utf8');
    source = path.basename(envPath);
  } else {
    throw new Error(`Neither ${path.basename(envPath)} nor ${path.basename(vaultPath)} found in ${cwd}`);
  }

  const parsed = parseEnv(rawContent);
  const schema = loadSchema(path.resolve(cwd, options.schemaFile ?? 'envguard.json'));

  const missing = [];
  if (schema) {
    for (const [key, rule] of Object.entries(schema)) {
      if (rule.required !== false && rule.default === undefined && !parsed.entries.has(key)) {
        missing.push(key);
      }
    }
  }

  if (missing.length > 0) {
    throw new Error(`Schema validation failed before launch. Missing required key(s): ${missing.join(', ')}`);
  }

  /** @type {Record<string, string>} */
  const envMap = {};
  for (const [key, entry] of parsed.entries) {
    envMap[key] = entry.value;
  }

  return { source, envMap, keyCount: Object.keys(envMap).length };
}

/**
 * Execute a child command with verified in-RAM environment variables.
 * @param {string[]} commandArgs
 * @param {{ cwd?: string, envFile?: string, vaultFile?: string, password?: string, schemaFile?: string }} [options]
 */
export function runWithEnv(commandArgs, options = {}) {
  if (!commandArgs || commandArgs.length === 0) {
    throw new Error('Specify a command after `--`, e.g.: envguard run -- node server.js');
  }
  const { envMap, source, keyCount } = loadRuntimeEnvInMemory(options);
  const [cmd, ...args] = commandArgs;
  const child = spawnSync(cmd, args, {
    cwd: options.cwd ?? process.cwd(),
    env: { ...process.env, ...envMap },
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });

  return {
    status: child.status ?? 1,
    source,
    keyCount,
  };
}
