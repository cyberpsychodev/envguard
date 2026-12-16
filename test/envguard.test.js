import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  parseEnv,
  isPlaceholderValue,
  shannonEntropy,
  analyzeEntropy,
  redactSecret,
  scanContent,
  scanDirectory,
  checkEnv,
  generateTypes,
  syncExample,
  formatScanSarif,
  startUiServer,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/envguard.js');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'envguard-test-'));
}

describe('parser', () => {
  it('parses standard, exported, quoted, multiline, and inline-commented entries', () => {
    const input = [
      '# Top comment',
      'PORT=8080 # server port',
      'export NODE_ENV=production',
      'QUOTED="hello\\nworld" # greeting',
      "SINGLE='literal # not a comment'",
      'MULTILINE="line1',
      'line2"',
      'PORT=9090',
    ].join('\n');

    const res = parseEnv(input);
    assert.equal(res.entries.get('PORT').value, '9090');
    assert.equal(res.entries.get('NODE_ENV').value, 'production');
    assert.equal(res.entries.get('QUOTED').value, 'hello\nworld');
    assert.equal(res.entries.get('QUOTED').comment, 'greeting');
    assert.equal(res.entries.get('SINGLE').value, 'literal # not a comment');
    assert.equal(res.entries.get('MULTILINE').value, 'line1\nline2');
    assert.equal(res.duplicates.length, 1);
    assert.equal(res.duplicates[0].key, 'PORT');
    assert.equal(res.syntaxIssues.length, 0);
  });

  it('detects placeholder values accurately', () => {
    assert.equal(isPlaceholderValue('<YOUR_API_KEY>'), true);
    assert.equal(isPlaceholderValue('changeme'), true);
    assert.equal(isPlaceholderValue('your_secret_here'), true);
    assert.equal(isPlaceholderValue('production'), false);
    assert.equal(isPlaceholderValue('https://api.myapp.io'), false);
  });
});

describe('entropy', () => {
  it('distinguishes high-entropy secrets from low-entropy strings and UUIDs', () => {
    assert.ok(shannonEntropy('aaaaaa') === 0);
    assert.ok(shannonEntropy('aB3$kL9!pQ2@zX7&mN4^wR8*tY5') > 4.4);

    const secret = analyzeEntropy('x9K2mP7qR4vW8zB3nL6jF1hD5cT0yG');
    assert.equal(secret.isHighEntropy, true);

    const uuid = analyzeEntropy('550e8400-e29b-41d4-a716-446655440000');
    assert.equal(uuid.isHighEntropy, false);

    const url = analyzeEntropy('https://api.example.com/v1/users/profile');
    assert.equal(url.isHighEntropy, false);
  });

  it('redacts secrets without leaking middle characters', () => {
    const redacted = redactSecret('super_secret_token_1234567890');
    assert.ok(redacted.startsWith('supe'));
    assert.ok(redacted.endsWith('90'));
    assert.ok(redacted.includes('****'));
    assert.ok(!redacted.includes('secret_token'));
  });
});

describe('scanner', () => {
  it('detects provider signatures and generic high-entropy assignments', () => {
    // Construct synthetic tokens dynamically so static scanners do not flag test fixtures
    const fakeAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
    const fakeGh = 'ghp_' + '1234567890abcdefghijklmnopqrstuvwxyz';
    const fakeGeneric = 'k9X2mP7qR4vW8zB3nL6jF1hD5cT0yG';

    const code = [
      `const awsKey = "${fakeAws}";`,
      `const ghToken = "${fakeGh}";`,
      `const ignored = "${fakeAws}"; // envguard-ignore`,
      `const webhookSecret = "${fakeGeneric}";`,
      `const db = "postgres://admin:S3cr3tPassw0rd!@db.prod.local:5432/app";`,
    ].join('\n');

    const findings = scanContent(code, 'src/demo.js');
    const ruleIds = findings.map((f) => f.ruleId);

    assert.ok(ruleIds.includes('EG001'), 'should detect AWS key');
    assert.ok(ruleIds.includes('EG002'), 'should detect GitHub PAT');
    assert.ok(ruleIds.includes('EG011'), 'should detect DB URI with credentials');
    assert.ok(ruleIds.includes('EG100'), 'should detect high-entropy generic secret');
    assert.equal(findings.filter((f) => f.line === 3).length, 0, 'should honor envguard-ignore');
  });

  it('produces valid SARIF 2.1.0 output', () => {
    const fakeDb = 'postgres://user:MySup3rS3cret!@localhost:5432/prod';
    const findings = scanContent(`const url = "${fakeDb}";`, 'src/db.js');
    const sarif = JSON.parse(formatScanSarif({ scannedFiles: 1, findings, durationMs: 1.2 }, '1.0.0'));

    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.name, 'envguard');
    assert.equal(sarif.runs[0].results.length, 1);
    assert.equal(sarif.runs[0].results[0].ruleId, 'EG011');
  });
});

describe('validator, typegen & sync', () => {
  it('detects drift and schema violations, generates env.d.ts, and safely syncs .env.example', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(dir, '.env.example'),
        'NODE_ENV=development # Runtime mode\nPORT=3000\nAPI_URL=https://example.com\nMISSING_KEY=<SET_ME>\n'
      );
      fs.writeFileSync(
        path.join(dir, '.env'),
        'NODE_ENV=invalid_env\nPORT=99999\nAPI_URL=not-a-url\nSTRIPE_SECRET_KEY=live_dummy_secret_value\n'
      );
      fs.writeFileSync(
        path.join(dir, 'envguard.json'),
        JSON.stringify({
          variables: {
            NODE_ENV: { type: 'enum', values: ['development', 'production'], required: true },
            PORT: { type: 'port', required: true },
            API_URL: { type: 'url', required: true },
            OPTIONAL_FLAG: { type: 'boolean', required: false },
          },
        })
      );

      const check = checkEnv({ cwd: dir });
      assert.equal(check.ok, false);
      const codes = check.issues.map((i) => i.code);
      assert.ok(codes.includes('DRIFT_MISSING_KEY'));
      assert.ok(codes.includes('DRIFT_UNDOCUMENTED_KEY'));
      assert.ok(codes.includes('SCHEMA_ENUM'));
      assert.ok(codes.includes('SCHEMA_PORT'));
      assert.ok(codes.includes('SCHEMA_URL'));

      // Type generation
      const types = generateTypes({ cwd: dir });
      assert.ok(types.content.includes('readonly NODE_ENV: "development" | "production";'));
      assert.ok(types.content.includes("readonly OPTIONAL_FLAG?: 'true' | 'false' | '1' | '0';"));
      assert.ok(types.keyCount >= 5);

      // Safe sync
      const synced = syncExample({ cwd: dir });
      assert.equal(synced.added.length, 1);
      assert.equal(synced.added[0].key, 'STRIPE_SECRET_KEY');
      assert.equal(synced.added[0].placeholder, '<YOUR_STRIPE_SECRET_KEY>');
      assert.ok(!synced.content.includes('live_dummy_secret_value'), 'must never leak real secret into .env.example');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('CLI integration', () => {
  it('runs --version and scan --format json end-to-end', () => {
    const version = execFileSync(process.execPath, [CLI_PATH, '--version'], { encoding: 'utf8' }).trim();
    assert.match(version, /^\d+\.\d+\.\d+$/);

    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, 'clean.js'), 'export const app = "hello world";\n');
      const out = execFileSync(process.execPath, [CLI_PATH, 'scan', '--cwd', dir, '--format', 'json'], {
        encoding: 'utf8',
      });
      const parsed = JSON.parse(out);
      assert.equal(parsed.scannedFiles, 1);
      assert.equal(parsed.findings.length, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('serves the interactive web UI dashboard and JSON/SARIF endpoints', async () => {
    const dir = makeTempDir();
    fs.writeFileSync(path.join(dir, '.env.example'), 'PORT=3000\n');
    const { server, url } = await startUiServer({ cwd: dir, port: 0, version: '1.1.0' });
    try {
      const htmlRes = await fetch(`${url}/`);
      assert.equal(htmlRes.status, 200);
      const html = await htmlRes.text();
      assert.ok(html.includes('envguard'));

      const reportRes = await fetch(`${url}/api/report`);
      assert.equal(reportRes.status, 200);
      const report = await reportRes.json();
      assert.equal(typeof report.score, 'number');
      assert.equal(report.types.keyCount, 1);

      const sarifRes = await fetch(`${url}/api/sarif`);
      assert.equal(sarifRes.status, 200);
      const sarif = await sarifRes.json();
      assert.equal(sarif.version, '2.1.0');
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
