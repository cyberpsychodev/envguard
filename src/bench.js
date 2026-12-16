/**
 * Built-in micro-benchmark suite (`envguard bench`).
 * Measures parser throughput, Shannon entropy speed, and scanner throughput.
 */

import { parseEnv } from './parser.js';
import { shannonEntropy } from './entropy.js';
import { scanContent } from './scanner.js';

/**
 * Run built-in performance benchmarks.
 * @param {{ iterations?: number }} [options]
 */
export function runBenchmarks(options = {}) {
  const iterations = options.iterations ?? 250;

  // 1. Parser benchmark (200-key .env file)
  const envLines = [];
  for (let i = 0; i < 200; i++) {
    envLines.push(`SERVICE_${i}_ENDPOINT="https://svc-${i}.internal.local/api" # service ${i}`);
  }
  const envPayload = envLines.join('\n');

  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    parseEnv(envPayload);
  }
  const parserMs = performance.now() - t0;
  const keysPerSec = Math.round((200 * iterations) / (parserMs / 1000));

  // 2. Shannon entropy benchmark
  const entropySample = 'x9K2mP7qR4vW8zB3nL6jF1hD5cT0yG9aB7cD';
  const entropyOps = iterations * 100;
  const t1 = performance.now();
  for (let i = 0; i < entropyOps; i++) {
    shannonEntropy(entropySample);
  }
  const entropyMs = performance.now() - t1;
  const entropyOpsPerSec = Math.round(entropyOps / (entropyMs / 1000));

  // 3. Scanner throughput benchmark (realistic source file)
  const codeChunk = Array.from({ length: 120 }, (_, idx) =>
    `export const handler_${idx} = (req) => ({ ok: true, id: ${idx}, env: process.env.NODE_ENV });`
  ).join('\n');
  const bytesTotal = Buffer.byteLength(codeChunk, 'utf8') * iterations;

  const t2 = performance.now();
  for (let i = 0; i < iterations; i++) {
    scanContent(codeChunk, 'bench.js');
  }
  const scanMs = performance.now() - t2;
  const mbPerSec = Number(((bytesTotal / (1024 * 1024)) / (scanMs / 1000)).toFixed(2));

  return {
    nodeVersion: process.version,
    iterations,
    parser: {
      durationMs: Number(parserMs.toFixed(2)),
      keysPerSec,
    },
    entropy: {
      durationMs: Number(entropyMs.toFixed(2)),
      opsPerSec: entropyOpsPerSec,
    },
    scanner: {
      durationMs: Number(scanMs.toFixed(2)),
      mbPerSec,
    },
  };
}
