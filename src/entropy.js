/**
 * Shannon entropy calculator and heuristic false-positive filter
 * for detecting high-entropy secrets in source code.
 */

/**
 * Compute Shannon entropy (in bits per character) of a string.
 * H(X) = -sum(p_i * log2(p_i))
 * @param {string} input
 * @returns {number}
 */
export function shannonEntropy(input) {
  if (!input || input.length === 0) return 0;

  const freq = new Map();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }

  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const FALSE_POSITIVE_PATTERNS = [
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, // UUID
  /^https?:\/\//i,                                                    // URL
  /^data:[a-z]+\/[a-z0-9.+-]+;base64,/i,                              // Data URI
  /^[a-z0-9_.-]+\/[a-z0-9_./-]+$/i,                                   // File or module path
  /^sha(256|384|512)-[A-Za-z0-9+/=]+$/i,                              // SRI integrity hash
  /^(example|sample|dummy|test|placeholder|changeme|your_)/i,         // Obvious placeholder
  /^[A-Z0-9_]+$/,                                                     // SCREAMING_SNAKE_CASE constant
  /^[a-z]+([A-Z][a-z0-9]+){2,}$/,                                     // camelCase identifier
  /^[a-z0-9]+(-[a-z0-9]+){2,}$/,                                      // kebab-case slug
  /^\.{0,2}\//,                                                       // Relative path
];

/**
 * Determine whether a candidate string is likely a real secret based on
 * character-set diversity, length, and Shannon entropy.
 * @param {string} candidate
 * @param {{ minLength?: number, minEntropy?: number }} [options]
 * @returns {{ isHighEntropy: boolean, entropy: number }}
 */
export function analyzeEntropy(candidate, options = {}) {
  const minLength = options.minLength ?? 20;
  const minEntropy = options.minEntropy ?? 4.2;

  if (!candidate || candidate.length < minLength || candidate.length > 256) {
    return { isHighEntropy: false, entropy: 0 };
  }

  if (/\s/.test(candidate)) {
    return { isHighEntropy: false, entropy: 0 };
  }

  for (const pattern of FALSE_POSITIVE_PATTERNS) {
    if (pattern.test(candidate)) {
      return { isHighEntropy: false, entropy: 0 };
    }
  }

  // Require at least 2 character classes (digits + letters, or mixed case)
  const hasLower = /[a-z]/.test(candidate);
  const hasUpper = /[A-Z]/.test(candidate);
  const hasDigit = /[0-9]/.test(candidate);
  const classCount = Number(hasLower) + Number(hasUpper) + Number(hasDigit);
  if (classCount < 2) {
    return { isHighEntropy: false, entropy: 0 };
  }

  const entropy = shannonEntropy(candidate);
  return {
    isHighEntropy: entropy >= minEntropy,
    entropy: Number(entropy.toFixed(2)),
  };
}

/**
 * Redact a secret string so it can be safely printed in terminal or CI logs.
 * Keeps at most 4 leading and 2 trailing characters.
 * @param {string} secret
 * @returns {string}
 */
export function redactSecret(secret) {
  if (!secret) return '***';
  if (secret.length <= 8) return '*'.repeat(secret.length);
  return `${secret.slice(0, 4)}${'*'.repeat(Math.min(12, secret.length - 6))}${secret.slice(-2)}`;
}
