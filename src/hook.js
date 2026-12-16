/**
 * Git pre-commit hook manager (`envguard hook install | uninstall | status`).
 * Blocks commits automatically when secret leaks are detected.
 */

import fs from 'node:fs';
import path from 'node:path';

const HOOK_MARKER = '# envguard-managed-hook';

const HOOK_SCRIPT = `#!/bin/sh
${HOOK_MARKER}
# Installed by envguard (cyberpsychodev) — blocks commits containing secret leaks.

echo "[envguard] Scanning staged diff for leaked secrets..."
if command -v envguard >/dev/null 2>&1; then
  envguard scan --staged
  STATUS=$?
else
  node ./bin/envguard.js scan --staged
  STATUS=$?
fi

if [ "$STATUS" -ne 0 ]; then
  echo "[envguard] Commit blocked: secret leak(s) detected. Remove secrets or add // envguard-ignore."
  exit 1
fi
exit 0
`;

/**
 * Resolve `.git/hooks/pre-commit` for a repository.
 * @param {string} cwd
 */
function resolveHookPath(cwd) {
  const gitDir = path.resolve(cwd, '.git');
  if (!fs.existsSync(gitDir)) {
    throw new Error(`Not a Git repository (no .git directory found in ${cwd})`);
  }
  return path.join(gitDir, 'hooks', 'pre-commit');
}

/**
 * Install the envguard pre-commit hook.
 * @param {{ cwd?: string, force?: boolean }} [options]
 */
export function installPreCommitHook(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const hookPath = resolveHookPath(cwd);

  if (fs.existsSync(hookPath) && !options.force) {
    const existing = fs.readFileSync(hookPath, 'utf8');
    if (existing.includes(HOOK_MARKER)) {
      return { installed: true, alreadyInstalled: true, hookPath };
    }
    throw new Error(`A custom pre-commit hook already exists at ${hookPath}. Pass --force to overwrite.`);
  }

  fs.mkdirSync(path.dirname(hookPath), { recursive: true });
  fs.writeFileSync(hookPath, HOOK_SCRIPT, { encoding: 'utf8', mode: 0o755 });
  try {
    fs.chmodSync(hookPath, 0o755);
  } catch {
    // Windows chmod is a no-op for execute bits
  }

  return { installed: true, alreadyInstalled: false, hookPath };
}

/**
 * Uninstall the envguard-managed pre-commit hook.
 * @param {{ cwd?: string }} [options]
 */
export function uninstallPreCommitHook(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const hookPath = resolveHookPath(cwd);

  if (!fs.existsSync(hookPath)) {
    return { removed: false, reason: 'Hook not found', hookPath };
  }

  const existing = fs.readFileSync(hookPath, 'utf8');
  if (!existing.includes(HOOK_MARKER)) {
    throw new Error(`Existing pre-commit hook at ${hookPath} is not managed by envguard; refusing to delete.`);
  }

  fs.unlinkSync(hookPath);
  return { removed: true, hookPath };
}

/**
 * Check whether the envguard pre-commit hook is installed.
 * @param {{ cwd?: string }} [options]
 */
export function getHookStatus(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const gitDir = path.resolve(cwd, '.git');
  if (!fs.existsSync(gitDir)) {
    return { isGitRepo: false, installed: false, hookPath: null };
  }
  const hookPath = path.join(gitDir, 'hooks', 'pre-commit');
  if (!fs.existsSync(hookPath)) {
    return { isGitRepo: true, installed: false, hookPath };
  }
  const existing = fs.readFileSync(hookPath, 'utf8');
  return {
    isGitRepo: true,
    installed: existing.includes(HOOK_MARKER),
    customHook: !existing.includes(HOOK_MARKER),
    hookPath,
  };
}
