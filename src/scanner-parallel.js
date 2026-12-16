/**
 * Multi-core `worker_threads` parallel secret scanner (`envguard scan --parallel`).
 * Automatically distributes file scanning across available CPU cores on large repos.
 */

import os from 'node:os';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';
import { collectFiles, scanFileSmart, loadCustomRules } from './scanner.js';

if (!isMainThread && parentPort && workerData?.envguardWorker) {
  const { rootDir, files, minEntropy, customRuleSpecs } = workerData;
  const customRules = (customRuleSpecs || []).map((r) => ({
    ...r,
    regex: new RegExp(r.pattern, r.flags || 'g'),
  }));
  const findings = [];
  for (const absPath of files) {
    findings.push(...scanFileSmart(absPath, rootDir, { minEntropy, customRules }));
  }
  parentPort.postMessage(findings);
}

/**
 * Scan a directory in parallel using `worker_threads` when file count justifies spawning.
 * Falls back transparently to single-threaded mode in SEA binaries or tiny repos.
 * @param {string} rootDir
 * @param {{ includeEnv?: boolean, minEntropy?: number, schemaFile?: string, workers?: number }} [options]
 */
export async function scanDirectoryParallel(rootDir, options = {}) {
  const start = performance.now();
  const files = collectFiles(rootDir, options);
  const customRules = loadCustomRules(rootDir, options.schemaFile);
  const maxWorkers = Math.max(
    1,
    Math.min(options.workers ?? (os.availableParallelism ? os.availableParallelism() : os.cpus().length), 8)
  );

  // For small file sets or SEA environments without a worker file URL, scan inline (zero overhead)
  let workerFileUrl = null;
  try {
    workerFileUrl = new URL(import.meta.url);
    if (workerFileUrl.protocol !== 'file:') workerFileUrl = null;
  } catch {
    workerFileUrl = null;
  }

  if (files.length < 24 || maxWorkers === 1 || !workerFileUrl) {
    const findings = [];
    for (const absPath of files) {
      findings.push(...scanFileSmart(absPath, rootDir, { minEntropy: options.minEntropy, customRules }));
    }
    return {
      scannedFiles: files.length,
      workersUsed: 1,
      findings,
      durationMs: Number((performance.now() - start).toFixed(1)),
    };
  }

  const chunkSize = Math.ceil(files.length / maxWorkers);
  const customRuleSpecs = customRules.map((r) => ({
    id: r.id,
    name: r.name,
    severity: r.severity,
    pattern: r.regex.source,
    flags: r.regex.flags,
    remediation: r.remediation,
  }));

  const jobs = [];
  for (let i = 0; i < files.length; i += chunkSize) {
    const slice = files.slice(i, i + chunkSize);
    jobs.push(
      new Promise((resolve, reject) => {
        const w = new Worker(fileURLToPath(workerFileUrl), {
          workerData: {
            envguardWorker: true,
            rootDir,
            files: slice,
            minEntropy: options.minEntropy,
            customRuleSpecs,
          },
        });
        w.once('message', resolve);
        w.once('error', reject);
      })
    );
  }

  const nested = await Promise.all(jobs);
  const findings = nested.flat();
  return {
    scannedFiles: files.length,
    workersUsed: jobs.length,
    findings,
    durationMs: Number((performance.now() - start).toFixed(1)),
  };
}
