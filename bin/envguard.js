#!/usr/bin/env node

/**
 * envguard CLI
 * Zero-dependency .env drift detector, secret leak scanner, schema validator,
 * and TypeScript declaration generator.
 */

import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
  checkEnv,
  scanDirectory,
  generateTypes,
  syncExample,
  diffEnvFiles,
  installPreCommitHook,
  uninstallPreCommitHook,
  getHookStatus,
  runBenchmarks,
  parseEnv,
  formatCheckText,
  formatScanText,
  formatScanSarif,
  formatScanHtml,
  formatDiffText,
  startUiServer,
} from '../src/index.js';
import { colors as c } from '../src/reporters.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../package.json'), 'utf8'));

const HELP_TEXT = `
${c.bold('envguard')} ${c.dim(`v${pkg.version} · by cyberpsychodev`)} — Zero-dependency .env auditor & secret leak scanner

${c.bold('USAGE')}
  envguard <command> [options]

${c.bold('COMMANDS')}
  check     Validate .env against .env.example and optional envguard.json schema
  scan      Scan repository for hardcoded secrets (27 rules + Shannon entropy)
  diff      Compare two .env files with automatic redaction (envguard diff A B)
  types     Generate TypeScript NodeJS.ProcessEnv declarations (env.d.ts)
  sync      Safely sync missing keys from .env into .env.example (auto-redacted)
  hook      Manage Git pre-commit secret guard (install | uninstall | status)
  watch     Watch workspace live for .env drift and secret leaks
  bench     Run built-in parser, entropy, and scanner performance benchmarks
  init      Generate a starter envguard.json schema from .env.example or .env
  ui        Launch the zero-dependency Cyberpsychosis Glass HUD (default port 4321)

${c.bold('COMMON OPTIONS')}
  --cwd <dir>          Target directory (default: current working directory)
  --format <fmt>       Output format: text | json | sarif | html (scan)
  --reveal             Show raw values in diff output (default: redacted)
  --force              Overwrite existing custom pre-commit hook
  -h, --help           Show this help message
  -v, --version        Print version

${c.bold('EXAMPLES')}
  envguard check --strict
  envguard scan --format html > audit-report.html
  envguard diff .env.example .env
  envguard hook install
  envguard watch
  envguard bench
  envguard ui --port 4321
`;

/**
 * Infer a starter schema from an existing .env.example or .env file.
 * @param {string} cwd
 */
function runInit(cwd, outFile) {
  const sourceCandidates = ['.env.example', '.env'];
  let sourcePath = null;
  for (const name of sourceCandidates) {
    const p = path.resolve(cwd, name);
    if (fs.existsSync(p)) {
      sourcePath = p;
      break;
    }
  }

  /** @type {Record<string, any>} */
  const variables = {};

  if (sourcePath) {
    const parsed = parseEnv(fs.readFileSync(sourcePath, 'utf8'));
    for (const key of parsed.order) {
      const entry = parsed.entries.get(key);
      const val = entry.value;
      /** @type {Record<string, any>} */
      const rule = { type: 'string', required: true };

      if (/port$/i.test(key)) {
        rule.type = 'port';
      } else if (/url|uri|endpoint|origin/i.test(key) || /^https?:\/\//i.test(val)) {
        rule.type = 'url';
      } else if (/email/i.test(key)) {
        rule.type = 'email';
      } else if (/^(true|false)$/i.test(val) || /^(enable|is|has|debug|use)_/i.test(key)) {
        rule.type = 'boolean';
      } else if (key === 'NODE_ENV') {
        rule.type = 'enum';
        rule.values = ['development', 'test', 'staging', 'production'];
      } else if (/^\d+$/.test(val)) {
        rule.type = 'number';
      }

      if (/(secret|token|key|password|private|jwt)/i.test(key)) {
        rule.secret = true;
      }
      if (entry.comment) {
        rule.description = entry.comment;
      }
      variables[key] = rule;
    }
  } else {
    variables.NODE_ENV = {
      type: 'enum',
      values: ['development', 'test', 'production'],
      required: true,
      description: 'Application runtime environment',
    };
    variables.PORT = {
      type: 'port',
      required: true,
      default: '3000',
      description: 'HTTP server listen port',
    };
  }

  const targetPath = path.resolve(cwd, outFile || 'envguard.json');
  const payload = {
    $schema: 'https://raw.githubusercontent.com/envguard/envguard/main/schema/envguard.schema.json',
    variables,
  };
  fs.writeFileSync(targetPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  console.log(
    c.green(`✔ Created ${path.relative(cwd, targetPath) || 'envguard.json'} with ${Object.keys(variables).length} variable rule(s).`)
  );
}

function main() {
  const args = process.argv.slice(2);

  if (args.length === 0 || args[0] === '-h' || args[0] === '--help') {
    console.log(HELP_TEXT.trim());
    process.exit(0);
  }

  if (args[0] === '-v' || args[0] === '--version') {
    console.log(pkg.version);
    process.exit(0);
  }

  const command = args[0];
  const rest = args.slice(1);

  let parsed;
  try {
    parsed = parseArgs({
      args: rest,
      allowPositionals: true,
      options: {
        cwd: { type: 'string' },
        env: { type: 'string' },
        example: { type: 'string' },
        schema: { type: 'string' },
        format: { type: 'string', default: 'text' },
        out: { type: 'string' },
        strict: { type: 'boolean', default: false },
        reveal: { type: 'boolean', default: false },
        force: { type: 'boolean', default: false },
        'dry-run': { type: 'boolean', default: false },
        stdout: { type: 'boolean', default: false },
        'include-env': { type: 'boolean', default: false },
        'min-entropy': { type: 'string' },
        port: { type: 'string', default: '4321' },
        host: { type: 'string', default: '127.0.0.1' },
        help: { type: 'boolean', short: 'h', default: false },
      },
    });
  } catch (err) {
    console.error(c.red(`Error: ${err.message}`));
    process.exit(2);
  }

  if (parsed.values.help) {
    console.log(HELP_TEXT.trim());
    process.exit(0);
  }

  const cwd = path.resolve(parsed.values.cwd || process.cwd());
  const format = parsed.values.format;

  switch (command) {
    case 'check': {
      const result = checkEnv({
        cwd,
        envFile: parsed.values.env,
        exampleFile: parsed.values.example,
        schemaFile: parsed.values.schema,
        strict: parsed.values.strict,
      });

      if (format === 'json') {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(formatCheckText(result));
      }

      process.exit(result.ok ? 0 : 1);
    }

    case 'scan': {
      const minEntropy = parsed.values['min-entropy']
        ? Number(parsed.values['min-entropy'])
        : undefined;
      const result = scanDirectory(cwd, {
        includeEnv: parsed.values['include-env'],
        minEntropy,
      });

      if (format === 'json') {
        console.log(JSON.stringify(result, null, 2));
      } else if (format === 'sarif') {
        console.log(formatScanSarif(result, pkg.version));
      } else if (format === 'html') {
        console.log(
          formatScanHtml(result, {
            projectName: path.basename(cwd),
            version: pkg.version,
          })
        );
      } else {
        console.log(formatScanText(result));
      }

      process.exit(result.findings.length === 0 ? 0 : 1);
    }

    case 'types': {
      const result = generateTypes({
        cwd,
        exampleFile: parsed.values.example,
        schemaFile: parsed.values.schema,
      });

      if (parsed.values.stdout) {
        process.stdout.write(result.content);
        process.exit(0);
      }

      const outPath = path.resolve(cwd, parsed.values.out || 'env.d.ts');
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, result.content, 'utf8');
      console.log(
        c.green(
          `✔ Generated ${path.relative(cwd, outPath) || 'env.d.ts'} with ${result.keyCount} typed variable(s) from ${result.sources.join(', ') || 'empty source'}.`
        )
      );
      process.exit(0);
    }

    case 'sync': {
      try {
        const result = syncExample({
          cwd,
          envFile: parsed.values.env,
          exampleFile: parsed.values.example,
          dryRun: parsed.values['dry-run'],
        });

        if (result.added.length === 0) {
          console.log(c.green('✔ .env.example is already up to date.'));
        } else {
          const verb = result.dryRun ? 'Would add' : 'Added';
          console.log(c.green(`✔ ${verb} ${result.added.length} key(s) to ${path.basename(result.examplePath)}:`));
          for (const item of result.added) {
            console.log(`  + ${c.cyan(item.key)}=${c.dim(item.placeholder)}`);
          }
        }
        process.exit(0);
      } catch (err) {
        console.error(c.red(`Error: ${err.message}`));
        process.exit(1);
      }
    }

    case 'init': {
      runInit(cwd, parsed.values.out);
      process.exit(0);
    }

    case 'diff': {
      const [fileA = '.env.example', fileB = '.env'] = parsed.positionals;
      try {
        const result = diffEnvFiles(fileA, fileB, {
          cwd,
          reveal: parsed.values.reveal,
        });
        if (format === 'json') {
          console.log(JSON.stringify(result, null, 2));
        } else {
          console.log(formatDiffText(result));
        }
        process.exit(result.hasDifferences ? 1 : 0);
      } catch (err) {
        console.error(c.red(`Error: ${err.message}`));
        process.exit(2);
      }
    }

    case 'hook': {
      const action = parsed.positionals[0] || 'status';
      try {
        if (action === 'install') {
          const res = installPreCommitHook({ cwd, force: parsed.values.force });
          console.log(
            c.green(
              res.alreadyInstalled
                ? `✔ envguard pre-commit hook is already installed (${res.hookPath}).`
                : `✔ Installed envguard pre-commit hook at ${res.hookPath}.`
            )
          );
        } else if (action === 'uninstall') {
          const res = uninstallPreCommitHook({ cwd });
          console.log(
            res.removed
              ? c.green(`✔ Removed envguard pre-commit hook (${res.hookPath}).`)
              : c.yellow(`! No envguard pre-commit hook found to remove.`)
          );
        } else {
          const st = getHookStatus({ cwd });
          if (!st.isGitRepo) {
            console.log(c.yellow('! Current directory is not a Git repository.'));
          } else if (st.installed) {
            console.log(c.green(`✔ envguard pre-commit hook is active (${st.hookPath}).`));
          } else if (st.customHook) {
            console.log(c.yellow(`! A custom pre-commit hook exists at ${st.hookPath}. Use --force to replace.`));
          } else {
            console.log(c.dim('• No pre-commit hook installed. Run `envguard hook install`.'));
          }
        }
        process.exit(0);
      } catch (err) {
        console.error(c.red(`Error: ${err.message}`));
        process.exit(1);
      }
    }

    case 'bench': {
      const res = runBenchmarks();
      if (format === 'json') {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(c.bold('envguard bench') + ' ' + c.dim(`(Node ${res.nodeVersion})`));
        console.log(`  Parser   : ${c.cyan(res.parser.keysPerSec.toLocaleString())} keys/sec ${c.dim(`(${res.parser.durationMs}ms)`)}`);
        console.log(`  Entropy  : ${c.cyan(res.entropy.opsPerSec.toLocaleString())} ops/sec ${c.dim(`(${res.entropy.durationMs}ms)`)}`);
        console.log(`  Scanner  : ${c.cyan(`${res.scanner.mbPerSec} MB/sec`)} ${c.dim(`(${res.scanner.durationMs}ms)`)}`);
      }
      process.exit(0);
    }

    case 'watch': {
      console.log(c.bold('envguard watch') + ' ' + c.dim(`v${pkg.version} — watching ${cwd}`));
      const runAudit = () => {
        const ts = new Date().toLocaleTimeString();
        const scan = scanDirectory(cwd);
        const check = checkEnv({ cwd, envFile: parsed.values.env, exampleFile: parsed.values.example });
        const status =
          scan.findings.length === 0 && check.ok
            ? c.green('CLEAN')
            : c.red(`${scan.findings.length} leak(s), ${check.issues.length} env issue(s)`);
        console.log(`[${c.dim(ts)}] ${status} ${c.dim(`(${scan.scannedFiles} files in ${scan.durationMs}ms)`)}`);
      };
      runAudit();
      let timer = null;
      fs.watch(cwd, { recursive: true }, (_evt, filename) => {
        if (!filename || /node_modules|\.git/.test(filename)) return;
        clearTimeout(timer);
        timer = setTimeout(runAudit, 250);
      });
      break;
    }

    case 'ui': {
      const port = Number(parsed.values.port || 4321);
      const host = parsed.values.host || '127.0.0.1';
      startUiServer({
        cwd,
        port,
        host,
        envFile: parsed.values.env,
        exampleFile: parsed.values.example,
        schemaFile: parsed.values.schema,
        version: pkg.version,
      })
        .then(({ url }) => {
          console.log(c.bold('envguard ui') + ' ' + c.dim(`v${pkg.version}`));
          console.log(c.green(`  ✔ Dashboard running at ${url}`));
          console.log(c.dim(`  Workspace: ${cwd}`));
          console.log(c.dim('  Press Ctrl+C to stop.'));
        })
        .catch((err) => {
          console.error(c.red(`Failed to start UI server: ${err.message}`));
          process.exit(1);
        });
      break;
    }

    default: {
      console.error(c.red(`Unknown command: "${command}"`));
      console.log(HELP_TEXT.trim());
      process.exit(2);
    }
  }
}

main();
