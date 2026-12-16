/**
 * Robust .env file parser with line tracking, duplicate detection,
 * inline comment stripping, quote handling, and multiline support.
 */

/**
 * @typedef {Object} EnvEntry
 * @property {string} key
 * @property {string} value
 * @property {string} rawValue
 * @property {number} line
 * @property {boolean} quoted
 * @property {string | null} quoteChar
 * @property {string | null} comment
 */

/**
 * @typedef {Object} ParseResult
 * @property {Map<string, EnvEntry>} entries
 * @property {Array<{ key: string, line: number, firstLine: number }>} duplicates
 * @property {Array<{ line: number, content: string, reason: string }>} syntaxIssues
 * @property {string[]} order
 */

const KEY_REGEX = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/;

/**
 * Strip unquoted inline comments (`# ...`) while preserving `#` inside values
 * when not preceded by whitespace.
 * @param {string} raw
 * @returns {{ value: string, comment: string | null }}
 */
function splitUnquotedComment(raw) {
  let commentIndex = -1;
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === '#' && (i === 0 || /\s/.test(raw[i - 1]))) {
      commentIndex = i;
      break;
    }
  }
  if (commentIndex === -1) {
    return { value: raw.trim(), comment: null };
  }
  return {
    value: raw.slice(0, commentIndex).trim(),
    comment: raw.slice(commentIndex + 1).trim() || null,
  };
}

/**
 * Unescape standard escape sequences in double-quoted .env values.
 * @param {string} str
 * @returns {string}
 */
function unescapeDoubleQuoted(str) {
  return str
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, '\\');
}

/**
 * Parse the contents of a `.env` file.
 * @param {string} content
 * @returns {ParseResult}
 */
export function parseEnv(content) {
  /** @type {Map<string, EnvEntry>} */
  const entries = new Map();
  /** @type {Array<{ key: string, line: number, firstLine: number }>} */
  const duplicates = [];
  /** @type {Array<{ line: number, content: string, reason: string }>} */
  const syntaxIssues = [];
  /** @type {string[]} */
  const order = [];

  const lines = content.replace(/\r\n/g, '\n').split('\n');

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }

    const match = KEY_REGEX.exec(trimmed);
    if (!match) {
      syntaxIssues.push({
        line: lineNum,
        content: trimmed,
        reason: 'Invalid assignment syntax (expected KEY=VALUE)',
      });
      continue;
    }

    const key = match[1];
    let rest = match[2].trim();
    let value = '';
    let quoted = false;
    let quoteChar = null;
    let comment = null;

    if (rest.startsWith('"') || rest.startsWith("'") || rest.startsWith('`')) {
      quoteChar = rest[0];
      quoted = true;
      let buffer = rest.slice(1);
      let closed = false;

      // Scan for closing quote (handling escaped quotes in double-quoted strings)
      const findClosingQuote = (str, q) => {
        for (let idx = 0; idx < str.length; idx++) {
          if (q === '"' && str[idx] === '\\') {
            idx++;
            continue;
          }
          if (str[idx] === q) {
            return idx;
          }
        }
        return -1;
      };

      let closeIdx = findClosingQuote(buffer, quoteChar);
      const chunks = [];

      while (closeIdx === -1 && i + 1 < lines.length) {
        chunks.push(buffer);
        i++;
        buffer = lines[i];
        closeIdx = findClosingQuote(buffer, quoteChar);
      }

      if (closeIdx !== -1) {
        closed = true;
        chunks.push(buffer.slice(0, closeIdx));
        const trailing = buffer.slice(closeIdx + 1).trim();
        if (trailing.startsWith('#')) {
          comment = trailing.slice(1).trim() || null;
        }
      } else {
        chunks.push(buffer);
      }

      const joined = chunks.join('\n');
      value = quoteChar === '"' ? unescapeDoubleQuoted(joined) : joined;

      if (!closed) {
        syntaxIssues.push({
          line: lineNum,
          content: trimmed,
          reason: `Unterminated ${quoteChar} quote for key ${key}`,
        });
      }
    } else {
      const split = splitUnquotedComment(rest);
      value = split.value;
      comment = split.comment;
    }

    if (entries.has(key)) {
      duplicates.push({
        key,
        line: lineNum,
        firstLine: entries.get(key).line,
      });
    } else {
      order.push(key);
    }

    entries.set(key, {
      key,
      value,
      rawValue: rest,
      line: lineNum,
      quoted,
      quoteChar,
      comment,
    });
  }

  return { entries, duplicates, syntaxIssues, order };
}

/**
 * Detect whether a value looks like an unfilled placeholder.
 * @param {string} value
 * @returns {boolean}
 */
export function isPlaceholderValue(value) {
  if (!value) return false;
  const v = value.trim().toLowerCase();
  const patterns = [
    /^<[^>]+>$/,
    /^\$\{[^}]+\}$/,
    /^(your|my|replace|insert|change|todo|fixme|dummy|sample|example|test)[-_]?/i,
    /(changeme|replace[-_]?me|placeholder|insert[-_]?here|secret[-_]?here|key[-_]?here)/i,
    /^x{4,}$/,
    /^\*{4,}$/,
  ];
  return patterns.some((re) => re.test(v));
}
