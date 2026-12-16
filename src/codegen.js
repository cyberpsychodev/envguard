/**
 * Runtime validator code generator (`envguard codegen --target js|zod`).
 * Generates a ready-to-import runtime validator module from envguard.json and/or .env.example.
 */

import fs from 'node:fs';
import path from 'node:path';
import { parseEnv } from './parser.js';
import { loadSchema } from './validator.js';

/**
 * Collect merged schema entries from `.env.example` and `envguard.json`.
 * @param {string} cwd
 * @param {string} [exampleFile]
 * @param {string} [schemaFile]
 */
function collectRules(cwd, exampleFile, schemaFile) {
  const examplePath = path.resolve(cwd, exampleFile ?? '.env.example');
  const schemaPath = path.resolve(cwd, schemaFile ?? 'envguard.json');
  /** @type {Record<string, import('./validator.js').SchemaField>} */
  const rules = {};

  if (fs.existsSync(examplePath)) {
    const parsed = parseEnv(fs.readFileSync(examplePath, 'utf8'));
    for (const key of parsed.order) {
      rules[key] = { type: 'string', required: true };
    }
  }

  const schema = loadSchema(schemaPath);
  if (schema) {
    for (const [key, rule] of Object.entries(schema)) {
      rules[key] = { ...(rules[key] || {}), ...rule };
    }
  }

  return rules;
}

/**
 * Generate a zero-dependency runtime JS validator (`env.js`).
 * @param {Record<string, import('./validator.js').SchemaField>} rules
 */
function buildZeroDepJs(rules) {
  const specJson = JSON.stringify(rules, null, 2);
  return `/**
 * Auto-generated runtime environment validator by envguard (cyberpsychodev).
 * Zero dependencies — fails fast on startup if required variables are missing or invalid.
 */

const SCHEMA = ${specJson};

export function loadEnv(source = process.env) {
  const errors = [];
  const parsed = {};

  for (const [key, rule] of Object.entries(SCHEMA)) {
    const raw = source[key] ?? rule.default;
    const isRequired = rule.required !== false;

    if (raw === undefined || raw === '') {
      if (isRequired) errors.push(\`Missing required env var: \${key}\`);
      else parsed[key] = undefined;
      continue;
    }

    const val = String(raw);
    if (rule.minLength && val.length < rule.minLength) {
      errors.push(\`\${key}: length must be >= \${rule.minLength}\`);
    }
    if (rule.pattern && !new RegExp(rule.pattern).test(val)) {
      errors.push(\`\${key}: does not match /\${rule.pattern}/\`);
    }

    switch (rule.type) {
      case 'number': {
        const n = Number(val);
        if (Number.isNaN(n)) errors.push(\`\${key}: expected number\`);
        else parsed[key] = n;
        break;
      }
      case 'port': {
        const p = Number(val);
        if (!Number.isInteger(p) || p < 1 || p > 65535) errors.push(\`\${key}: expected port 1-65535\`);
        else parsed[key] = p;
        break;
      }
      case 'boolean': {
        const low = val.toLowerCase();
        if (!['true', 'false', '1', '0', 'yes', 'no'].includes(low)) errors.push(\`\${key}: expected boolean\`);
        else parsed[key] = ['true', '1', 'yes'].includes(low);
        break;
      }
      case 'url': {
        try { new URL(val); parsed[key] = val; } catch { errors.push(\`\${key}: expected valid URL\`); }
        break;
      }
      case 'enum': {
        if (Array.isArray(rule.values) && !rule.values.includes(val)) {
          errors.push(\`\${key}: expected one of [\${rule.values.join(', ')}]\`);
        } else {
          parsed[key] = val;
        }
        break;
      }
      case 'json': {
        try { parsed[key] = JSON.parse(val); } catch { errors.push(\`\${key}: expected valid JSON\`); }
        break;
      }
      default:
        parsed[key] = val;
    }
  }

  if (errors.length > 0) {
    throw new Error('Environment validation failed:\\n  - ' + errors.join('\\n  - '));
  }

  return Object.freeze(parsed);
}

export const env = loadEnv();
`;
}

/**
 * Generate a Zod TypeScript schema (`env.schema.ts`).
 * @param {Record<string, import('./validator.js').SchemaField>} rules
 */
function buildZodTs(rules) {
  const lines = [
    '/**',
    ' * Auto-generated Zod environment schema by envguard (cyberpsychodev).',
    ' */',
    "import { z } from 'zod';",
    '',
    'export const envSchema = z.object({',
  ];

  for (const [key, rule] of Object.entries(rules)) {
    let expr = 'z.string().min(1)';
    if (rule.type === 'number') expr = 'z.coerce.number()';
    else if (rule.type === 'port') expr = 'z.coerce.number().int().min(1).max(65535)';
    else if (rule.type === 'boolean') expr = "z.enum(['true', 'false', '1', '0']).transform((v) => v === 'true' || v === '1')";
    else if (rule.type === 'url') expr = 'z.string().url()';
    else if (rule.type === 'email') expr = 'z.string().email()';
    else if (rule.type === 'enum' && Array.isArray(rule.values) && rule.values.length > 0) {
      expr = `z.enum([${rule.values.map((v) => JSON.stringify(v)).join(', ')}])`;
    }
    if (rule.minLength && (!rule.type || rule.type === 'string')) {
      expr = `z.string().min(${rule.minLength})`;
    }
    if (rule.default !== undefined) {
      expr += `.default(${JSON.stringify(rule.default)})`;
    } else if (rule.required === false) {
      expr += '.optional()';
    }
    lines.push(`  ${key}: ${expr},`);
  }

  lines.push(
    '});',
    '',
    'export type Env = z.infer<typeof envSchema>;',
    'export const env: Env = envSchema.parse(process.env);',
    ''
  );
  return lines.join('\n');
}

/**
 * Generate runtime validator code (`js` or `zod`).
 * @param {{ cwd?: string, target?: 'js' | 'zod', exampleFile?: string, schemaFile?: string }} [options]
 */
export function generateValidatorCode(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const target = options.target ?? 'js';
  const rules = collectRules(cwd, options.exampleFile, options.schemaFile);
  const content = target === 'zod' ? buildZodTs(rules) : buildZeroDepJs(rules);
  return {
    target,
    keyCount: Object.keys(rules).length,
    content,
  };
}
