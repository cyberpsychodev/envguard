/**
 * .env drift detection and schema validation engine.
 */

import fs from 'node:fs';
import path from 'node:path';
import { parseEnv, isPlaceholderValue } from './parser.js';

/**
 * @typedef {Object} CheckIssue
 * @property {string} code
 * @property {'error' | 'warning'} severity
 * @property {string} key
 * @property {string} message
 * @property {number | null} [line]
 */

/**
 * @typedef {Object} SchemaField
 * @property {'string' | 'number' | 'boolean' | 'url' | 'email' | 'port' | 'enum' | 'json'} [type]
 * @property {boolean} [required]
 * @property {number} [minLength]
 * @property {string} [pattern]
 * @property {string[]} [values]
 * @property {string} [description]
 * @property {boolean} [secret]
 * @property {string} [default]
 */

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Validate a single env value against a schema field definition.
 * @param {string} key
 * @param {string} value
 * @param {SchemaField} rule
 * @param {number | null} line
 * @returns {CheckIssue[]}
 */
function validateAgainstRule(key, value, rule, line) {
  /** @type {CheckIssue[]} */
  const issues = [];

  if (rule.minLength !== undefined && value.length < rule.minLength) {
    issues.push({
      code: 'SCHEMA_MIN_LENGTH',
      severity: 'error',
      key,
      line,
      message: `Expected length >= ${rule.minLength}, got ${value.length}`,
    });
  }

  if (rule.pattern) {
    try {
      const re = new RegExp(rule.pattern);
      if (!re.test(value)) {
        issues.push({
          code: 'SCHEMA_PATTERN',
          severity: 'error',
          key,
          line,
          message: `Value does not match pattern /${rule.pattern}/`,
        });
      }
    } catch {
      issues.push({
        code: 'SCHEMA_INVALID_REGEX',
        severity: 'warning',
        key,
        line,
        message: `Schema contains invalid regex: ${rule.pattern}`,
      });
    }
  }

  switch (rule.type) {
    case 'number': {
      if (value.trim() === '' || Number.isNaN(Number(value))) {
        issues.push({
          code: 'SCHEMA_TYPE',
          severity: 'error',
          key,
          line,
          message: `Expected a valid number`,
        });
      }
      break;
    }
    case 'port': {
      const n = Number(value);
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        issues.push({
          code: 'SCHEMA_PORT',
          severity: 'error',
          key,
          line,
          message: `Expected a valid TCP/UDP port (1-65535)`,
        });
      }
      break;
    }
    case 'boolean': {
      if (!['true', 'false', '1', '0', 'yes', 'no'].includes(value.toLowerCase())) {
        issues.push({
          code: 'SCHEMA_BOOLEAN',
          severity: 'error',
          key,
          line,
          message: `Expected a boolean (true/false/1/0/yes/no)`,
        });
      }
      break;
    }
    case 'url': {
      try {
        new URL(value);
      } catch {
        issues.push({
          code: 'SCHEMA_URL',
          severity: 'error',
          key,
          line,
          message: `Expected a valid URL (including protocol, e.g. https://...)`,
        });
      }
      break;
    }
    case 'email': {
      if (!EMAIL_REGEX.test(value)) {
        issues.push({
          code: 'SCHEMA_EMAIL',
          severity: 'error',
          key,
          line,
          message: `Expected a valid email address`,
        });
      }
      break;
    }
    case 'enum': {
      if (Array.isArray(rule.values) && !rule.values.includes(value)) {
        issues.push({
          code: 'SCHEMA_ENUM',
          severity: 'error',
          key,
          line,
          message: `Expected one of [${rule.values.join(', ')}]`,
        });
      }
      break;
    }
    case 'json': {
      try {
        JSON.parse(value);
      } catch {
        issues.push({
          code: 'SCHEMA_JSON',
          severity: 'error',
          key,
          line,
          message: `Expected valid JSON`,
        });
      }
      break;
    }
    default:
      break;
  }

  return issues;
}

/**
 * Load an optional envguard.json schema file.
 * @param {string} schemaPath
 * @returns {Record<string, SchemaField> | null}
 */
export function loadSchema(schemaPath) {
  if (!schemaPath || !fs.existsSync(schemaPath)) return null;
  const raw = fs.readFileSync(schemaPath, 'utf8');
  const parsed = JSON.parse(raw);
  return parsed.variables || parsed;
}

/**
 * Compare `.env` against `.env.example` and optional `envguard.json` schema.
 * @param {{ cwd?: string, envFile?: string, exampleFile?: string, schemaFile?: string, strict?: boolean }} [options]
 */
export function checkEnv(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const envPath = path.resolve(cwd, options.envFile ?? '.env');
  const examplePath = path.resolve(cwd, options.exampleFile ?? '.env.example');
  const schemaPath = path.resolve(cwd, options.schemaFile ?? 'envguard.json');
  const strict = options.strict ?? false;

  /** @type {CheckIssue[]} */
  const issues = [];

  const hasEnv = fs.existsSync(envPath);
  const hasExample = fs.existsSync(examplePath);
  const schema = loadSchema(schemaPath);

  if (!hasEnv) {
    issues.push({
      code: 'ENV_MISSING',
      severity: 'error',
      key: '*',
      line: null,
      message: `Environment file not found: ${path.relative(cwd, envPath) || '.env'}`,
    });
    return {
      envPath,
      examplePath: hasExample ? examplePath : null,
      schemaPath: schema ? schemaPath : null,
      totalKeys: 0,
      issues,
      ok: false,
    };
  }

  const envParsed = parseEnv(fs.readFileSync(envPath, 'utf8'));
  const exampleParsed = hasExample ? parseEnv(fs.readFileSync(examplePath, 'utf8')) : null;

  // Syntax issues in .env
  for (const syn of envParsed.syntaxIssues) {
    issues.push({
      code: 'ENV_SYNTAX',
      severity: 'error',
      key: `line:${syn.line}`,
      line: syn.line,
      message: syn.reason,
    });
  }

  // Duplicate keys in .env
  for (const dup of envParsed.duplicates) {
    issues.push({
      code: 'ENV_DUPLICATE',
      severity: 'warning',
      key: dup.key,
      line: dup.line,
      message: `Duplicate key (first defined on line ${dup.firstLine})`,
    });
  }

  // Drift vs .env.example
  if (exampleParsed) {
    for (const [key] of exampleParsed.entries) {
      if (!envParsed.entries.has(key)) {
        issues.push({
          code: 'DRIFT_MISSING_KEY',
          severity: 'error',
          key,
          line: null,
          message: `Present in ${path.basename(examplePath)} but missing from ${path.basename(envPath)}`,
        });
      }
    }

    for (const [key, entry] of envParsed.entries) {
      if (!exampleParsed.entries.has(key)) {
        issues.push({
          code: 'DRIFT_UNDOCUMENTED_KEY',
          severity: strict ? 'error' : 'warning',
          key,
          line: entry.line,
          message: `Defined in ${path.basename(envPath)} but undocumented in ${path.basename(examplePath)}`,
        });
      }
    }
  }

  // Empty values and leftover placeholders in .env
  for (const [key, entry] of envParsed.entries) {
    const schemaRule = schema?.[key];
    const isOptional = schemaRule && schemaRule.required === false;

    if (entry.value === '' && !isOptional) {
      issues.push({
        code: 'ENV_EMPTY_VALUE',
        severity: strict ? 'error' : 'warning',
        key,
        line: entry.line,
        message: `Key has an empty value`,
      });
    } else if (isPlaceholderValue(entry.value)) {
      issues.push({
        code: 'ENV_PLACEHOLDER_VALUE',
        severity: 'warning',
        key,
        line: entry.line,
        message: `Value looks like an unfilled placeholder ("${entry.value}")`,
      });
    }
  }

  // Schema validation
  if (schema) {
    for (const [key, rule] of Object.entries(schema)) {
      const entry = envParsed.entries.get(key);
      const isRequired = rule.required !== false;

      if (!entry) {
        if (isRequired && rule.default === undefined) {
          // Avoid duplicating DRIFT_MISSING_KEY if already reported
          const alreadyMissing = issues.some((i) => i.code === 'DRIFT_MISSING_KEY' && i.key === key);
          if (!alreadyMissing) {
            issues.push({
              code: 'SCHEMA_REQUIRED',
              severity: 'error',
              key,
              line: null,
              message: `Required by schema (${path.basename(schemaPath)}) but missing from ${path.basename(envPath)}`,
            });
          }
        }
        continue;
      }

      if (entry.value !== '') {
        issues.push(...validateAgainstRule(key, entry.value, rule, entry.line));
      }
    }
  }

  const hasErrors = issues.some((i) => i.severity === 'error');
  return {
    envPath,
    examplePath: hasExample ? examplePath : null,
    schemaPath: schema ? schemaPath : null,
    totalKeys: envParsed.entries.size,
    issues,
    ok: !hasErrors,
  };
}
