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
  diffEnvFiles,
  loadIgnoreMatcher,
  installPreCommitHook,
  uninstallPreCommitHook,
  getHookStatus,
  runBenchmarks,
  SECRET_RULES,
  loadCustomRules,
  scanLargeFile,
  scanDirectoryParallel,
  scanGitHistory,
  writeBaseline,
  loadBaseline,
  loadRuntimeEnvInMemory,
  checkMonorepo,
  detectUnusedEnv,
  encryptText,
  decryptText,
  generateValidatorCode,
  generateScoreBadge,
  renderTuiFrame,
  formatScanSarif,
  formatScanHtml,
  startUiServer,
  buildDashboardReport,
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

      const htmlAuditRes = await fetch(`${url}/api/report.html`);
      assert.equal(htmlAuditRes.status, 200);
      const htmlAudit = await htmlAuditRes.text();
      assert.ok(htmlAudit.includes('envguard Security Audit Report'));
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('v1.3.0 enterprise features', () => {
  it('supports 26 provider signatures plus file/next-line suppression and .envguardignore', () => {
    assert.ok(SECRET_RULES.length >= 26);

    const fakeHf = 'hf_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789';
    const fakeLinear = 'lin_api_' + '1234567890abcdefghijklmnopqrstuvwxyz';
    const code = [
      `const a = "${fakeHf}";`,
      '// envguard-ignore-next-line',
      `const b = "${fakeLinear}";`,
    ].join('\n');
    const findings = scanContent(code, 'test.js');
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'EG019');

    const ignoredFile = scanContent(`// envguard-ignore-file\nconst a = "${fakeHf}";\n`, 'ignored.js');
    assert.equal(ignoredFile.length, 0);

    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '.envguardignore'), 'fixtures/\n*.mock.js\n');
      const matcher = loadIgnoreMatcher(dir);
      assert.equal(matcher.isIgnored('fixtures/fake.js', false), true);
      assert.equal(matcher.isIgnored('src/auth.mock.js', false), true);
      assert.equal(matcher.isIgnored('src/auth.js', false), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('diffs two .env files with automatic redaction and generates HTML reports', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '.env.a'), 'PORT=3000\nAPI_SECRET=old_secret_value_12345\nREMOVED=1\n');
      fs.writeFileSync(path.join(dir, '.env.b'), 'PORT=3000\nAPI_SECRET=new_secret_value_67890\nADDED=yes\n');

      const diff = diffEnvFiles('.env.a', '.env.b', { cwd: dir });
      assert.equal(diff.hasDifferences, true);
      assert.equal(diff.added[0].key, 'ADDED');
      assert.equal(diff.removed[0].key, 'REMOVED');
      assert.equal(diff.changed[0].key, 'API_SECRET');
      assert.ok(!diff.changed[0].to.includes('new_secret_value'), 'secret value must be redacted by default');

      const html = formatScanHtml({ scannedFiles: 2, findings: [], durationMs: 1.1 }, { projectName: 'demo' });
      assert.ok(html.includes('Zero secret leaks detected'));
      assert.ok(html.includes('cyberpsychodev'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('installs, inspects, and uninstalls Git pre-commit hook and runs benchmarks', () => {
    const dir = makeTempDir();
    try {
      fs.mkdirSync(path.join(dir, '.git', 'hooks'), { recursive: true });
      assert.equal(getHookStatus({ cwd: dir }).installed, false);

      const inst = installPreCommitHook({ cwd: dir });
      assert.equal(inst.installed, true);
      assert.equal(getHookStatus({ cwd: dir }).installed, true);

      const uninst = uninstallPreCommitHook({ cwd: dir });
      assert.equal(uninst.removed, true);
      assert.equal(getHookStatus({ cwd: dir }).installed, false);

      const bench = runBenchmarks({ iterations: 20 });
      assert.ok(bench.parser.keysPerSec > 0);
      assert.ok(bench.entropy.opsPerSec > 0);
      assert.ok(bench.scanner.mbPerSec > 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('v1.3.1 full suite (vault, unused, monorepo, customRules, codegen, badge, TUI, UI actions)', () => {
  it('encrypts and decrypts .env vault with AES-256-GCM and rejects wrong passphrases', () => {
    const plain = 'DATABASE_URL=postgres://user:pass@localhost:5432/db\nJWT_SECRET=ultra_secret_value\n';
    const vault = encryptText(plain, 'CyberPsychosis!2026');
    assert.ok(vault.includes('aes-256-gcm'));
    assert.ok(!vault.includes('ultra_secret_value'));
    assert.equal(decryptText(vault, 'CyberPsychosis!2026'), plain);
    assert.throws(() => decryptText(vault, 'WrongPassphrase!'), /Decryption failed/);
  });

  it('detects unused and undeclared env keys, supports customRules, and audits monorepos', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '.env.example'), 'USED_KEY=1\nDEAD_KEY=2\n');
      fs.writeFileSync(path.join(dir, 'index.js'), 'export const a = process.env.USED_KEY + process.env.GHOST_KEY;\n');
      fs.writeFileSync(
        path.join(dir, 'envguard.json'),
        JSON.stringify({
          variables: { USED_KEY: { type: 'number', required: true } },
          customRules: [
            {
              id: 'CUST01',
              name: 'Internal Cyber Token',
              severity: 'critical',
              pattern: 'CYBER_[A-Z0-9]{12}',
              remediation: 'Rotate internal token.',
            },
          ],
        })
      );

      const unusedRes = detectUnusedEnv({ cwd: dir });
      assert.equal(unusedRes.unused[0].key, 'DEAD_KEY');
      assert.equal(unusedRes.undeclared[0].key, 'GHOST_KEY');

      const custom = loadCustomRules(dir);
      assert.equal(custom.length, 1);
      const customFindings = scanContent('const t = "CYBER_A1B2C3D4E5F6";', 'app.js', { customRules: custom });
      assert.equal(customFindings[0].ruleId, 'CUST01');

      // Monorepo discovery
      fs.mkdirSync(path.join(dir, 'apps', 'api'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'apps', 'api', '.env.example'), 'PORT=4000\n');
      fs.writeFileSync(path.join(dir, 'apps', 'api', '.env'), 'PORT=4000\n');
      const mono = checkMonorepo({ cwd: dir });
      assert.ok(mono.workspaceCount >= 2);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('generates JS/Zod runtime validators, SVG score badge, TUI frames, and live UI actions', async () => {
    const dir = makeTempDir();
    fs.writeFileSync(path.join(dir, '.env.example'), 'PORT=3000\n');
    fs.writeFileSync(path.join(dir, '.env'), 'PORT=3000\nNEW_SECRET=super_secret_12345\n');
    fs.writeFileSync(
      path.join(dir, 'envguard.json'),
      JSON.stringify({ variables: { PORT: { type: 'port', required: true } } })
    );

    const { server, url } = await startUiServer({ cwd: dir, port: 0, version: '1.3.1' });
    try {
      const jsCode = generateValidatorCode({ cwd: dir, target: 'js' });
      assert.ok(jsCode.content.includes('export function loadEnv'));

      const zodCode = generateValidatorCode({ cwd: dir, target: 'zod' });
      assert.ok(zodCode.content.includes("import { z } from 'zod'"));

      const svg = generateScoreBadge(92);
      assert.ok(svg.includes('<svg') && svg.includes('92/100'));

      const report = buildDashboardReport({ cwd: dir, version: '1.3.1' });
      const tuiFrame = renderTuiFrame(report, { tab: 0 });
      assert.ok(tuiFrame.includes('CYBERPSYCHOSIS TUI'));

      const badgeRes = await fetch(`${url}/api/badge.svg`);
      assert.equal(badgeRes.status, 200);
      assert.ok((await badgeRes.text()).includes('<svg'));

      const typesAct = await fetch(`${url}/api/actions/types`, { method: 'POST' });
      assert.equal((await typesAct.json()).ok, true);
      assert.equal(fs.existsSync(path.join(dir, 'env.d.ts')), true);

      const syncAct = await fetch(`${url}/api/actions/sync`, { method: 'POST' });
      const syncJson = await syncAct.json();
      assert.equal(syncJson.ok, true);
      assert.equal(syncJson.addedCount, 1);
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('v1.3.2 high-performance engine (cache, baseline, streaming, parallel, RAM runner)', () => {
  it('supports incremental scan cache, salted baseline filtering, and O(1) streaming large files', async () => {
    const dir = makeTempDir();
    try {
      const fakeDb = 'postgres://admin:S3cr3tPassw0rd!@db.local:5432/prod';
      const bigFile = path.join(dir, 'big.log');
      // Create a ~600 KB file with a leak near the end
      const padding = 'info: request completed ok in 2ms\n'.repeat(18000);
      fs.writeFileSync(bigFile, `${padding}url="${fakeDb}"\n`);

      const streamFindings = scanLargeFile(bigFile, 'big.log');
      assert.equal(streamFindings.length, 1);
      assert.equal(streamFindings[0].ruleId, 'EG011');
      assert.ok(streamFindings[0].line > 17000);

      // First scan populates cache; second scan hits cache
      const first = scanDirectory(dir, { cache: true });
      assert.equal(first.findings.length, 1);
      const second = scanDirectory(dir, { cache: true });
      assert.equal(second.cacheHits, 1);
      assert.equal(second.findings.length, 1);

      // Baseline suppresses legacy finding
      writeBaseline(dir, first.findings);
      assert.ok(loadBaseline(dir));
      const baselined = scanDirectory(dir, { baseline: true });
      assert.equal(baselined.findings.length, 0);
      assert.equal(baselined.suppressedByBaseline, 1);

      // Parallel worker scanner
      const par = await scanDirectoryParallel(dir);
      assert.equal(par.findings.length, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('loads and decrypts .env.enc purely in RAM without writing plaintext .env to disk', () => {
    const dir = makeTempDir();
    try {
      const plain = 'PORT=8080\nSECRET_KEY=ram_only_secret_999\n';
      const enc = encryptText(plain, 'SuperStrongPass!2026');
      fs.writeFileSync(path.join(dir, '.env.enc'), enc);
      fs.writeFileSync(
        path.join(dir, 'envguard.json'),
        JSON.stringify({ variables: { PORT: { type: 'port', required: true } } })
      );

      const loaded = loadRuntimeEnvInMemory({ cwd: dir, password: 'SuperStrongPass!2026' });
      assert.equal(loaded.envMap.PORT, '8080');
      assert.equal(loaded.envMap.SECRET_KEY, 'ram_only_secret_999');
      assert.equal(fs.existsSync(path.join(dir, '.env')), false, 'must never write plaintext .env to disk');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
