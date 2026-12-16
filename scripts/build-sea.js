/**
 * Zero-dependency Single Executable Application (SEA) builder for envguard.
 * Bundles all ESM modules in topological order into a single file and compiles
 * a native standalone executable using Node.js `--build-sea`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));

const outDir = path.resolve(process.argv[2] || path.join(rootDir, 'dist'));
fs.mkdirSync(outDir, { recursive: true });

// Topological module order (leaves first, CLI entry last)
const MODULE_ORDER = [
  'src/parser.js',
  'src/entropy.js',
  'src/ignore.js',
  'src/cache.js',
  'src/baseline.js',
  'src/scanner.js',
  'src/scanner-parallel.js',
  'src/validator.js',
  'src/typegen.js',
  'src/sync.js',
  'src/diff.js',
  'src/hook.js',
  'src/bench.js',
  'src/vault.js',
  'src/runner.js',
  'src/git-history.js',
  'src/unused.js',
  'src/monorepo.js',
  'src/codegen.js',
  'src/badge.js',
  'src/reporters.js',
  'src/ui.js',
  'src/tui.js',
  'bin/envguard.js',
];

const nodeImports = new Set();
const chunks = [];

for (const rel of MODULE_ORDER) {
  let code = fs.readFileSync(path.join(rootDir, rel), 'utf8').replace(/\r\n/g, '\n');

  // Remove shebang
  code = code.replace(/^#!.*\n/, '');

  // Collect `import X from 'node:Y'` and `import { a, b } from 'node:Y'`
  code = code.replace(/^import\s+([\s\S]*?)\s+from\s+['"](node:[^'"]+)['"];?\s*$/gm, (_, spec, mod) => {
    nodeImports.add(`import ${spec.trim()} from '${mod}';`);
    return '';
  });

  // Remove internal relative imports (all declarations share the bundled module scope)
  code = code.replace(/^import\s+[\s\S]*?\s+from\s+['"]\.\.?\/[^'"]+['"];?\s*$/gm, '');

  // Normalize `export { c as colors };` -> `const colors = c;` (avoiding duplicate `c` declarations)
  if (rel === 'src/reporters.js') {
    code = code.replace(/\bconst c\s*=/, 'const colors =');
    code = code.replace(/\bc\.(bold|dim|red|green|yellow|cyan|magenta|reset)\b/g, 'colors.$1');
    code = code.replace(/^export\s+\{\s*c\s+as\s+colors\s*\};?\s*$/gm, '');
  }
  if (rel === 'bin/envguard.js') {
    code = code.replace(/\bc\.(bold|dim|red|green|yellow|cyan|magenta|reset)\b/g, 'colors.$1');
  }

  // Strip `export ` prefixes from declarations
  code = code.replace(/^export\s+(?=(?:async\s+)?(?:function|const|let|var|class)\b)/gm, '');

  // Rename conflicting local helper `escapeHtml` in reporters.js vs ui.js
  if (rel === 'src/reporters.js') {
    code = code.replace(/\bfunction escapeHtml\b/g, 'function escapeReportHtml');
    code = code.replace(/\bescapeHtml\(/g, 'escapeReportHtml(');
  }

  // Rename conflicting `SENSITIVE_KEY` vs `SENSITIVE_KEY_PATTERN` (already distinct) and `KEY_REGEX`
  chunks.push(`// ===== ${rel} =====\n${code.trim()}\n`);
}

// Deduplicate node imports cleanly
const mergedImports = new Map();
for (const line of nodeImports) {
  const m = /^import\s+(.+)\s+from\s+'(node:[^']+)';$/.exec(line);
  if (!m) continue;
  const spec = m[1].trim();
  const mod = m[2];
  if (!mergedImports.has(mod)) mergedImports.set(mod, { def: null, named: new Set() });
  const rec = mergedImports.get(mod);
  if (spec.startsWith('{')) {
    const inner = spec.slice(1, -1).split(',').map((s) => s.trim()).filter(Boolean);
    for (const item of inner) rec.named.add(item);
  } else {
    rec.def = spec;
  }
}

const importHeader = [];
for (const [mod, rec] of mergedImports) {
  if (rec.def && rec.named.size > 0) {
    importHeader.push(`import ${rec.def}, { ${Array.from(rec.named).join(', ')} } from '${mod}';`);
  } else if (rec.def) {
    importHeader.push(`import ${rec.def} from '${mod}';`);
  } else if (rec.named.size > 0) {
    importHeader.push(`import { ${Array.from(rec.named).join(', ')} } from '${mod}';`);
  }
}

const bundlePath = path.join(outDir, 'envguard-bundle.mjs');
const bundleContent = `${importHeader.join('\n')}\n\n${chunks.join('\n')}\n`;
fs.writeFileSync(bundlePath, bundleContent, 'utf8');

// Verify bundled script runs cleanly before SEA compilation
const ver = execFileSync(process.execPath, [bundlePath, '--version'], { encoding: 'utf8' }).trim();
console.log(`Bundle verified: envguard v${ver} (${bundlePath})`);

const exeName = process.platform === 'win32'
  ? `envguard-v${pkg.version}-win-x64.exe`
  : `envguard-v${pkg.version}-${process.platform}-${process.arch}`;
const exePath = path.join(outDir, exeName);

const seaConfigPath = path.join(outDir, 'sea-config.json');
fs.writeFileSync(
  seaConfigPath,
  JSON.stringify(
    {
      main: bundlePath,
      mainFormat: 'module',
      output: exePath,
      disableExperimentalSEAWarning: true,
      useSnapshot: false,
      useCodeCache: true,
    },
    null,
    2
  ),
  'utf8'
);

console.log(`Compiling standalone executable via Node ${process.version} --build-sea...`);
execFileSync(process.execPath, [`--build-sea=${seaConfigPath}`], { stdio: 'inherit' });

// Smoke-test the compiled native .exe!
const exeVer = execFileSync(exePath, ['--version'], { encoding: 'utf8' }).trim();
console.log(`✔ Standalone executable verified: ${exePath} (v${exeVer})`);
