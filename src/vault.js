/**
 * Zero-dependency AES-256-GCM encrypted .env vault (`envguard encrypt` / `envguard decrypt`).
 * Uses Node.js built-in `node:crypto` with scrypt key derivation and authenticated encryption.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const FORMAT_VERSION = 'envguard-vault-v1';
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };

/**
 * Encrypt plaintext content using AES-256-GCM + scrypt.
 * @param {string} plaintext
 * @param {string} password
 * @returns {string} JSON vault envelope
 */
export function encryptText(plaintext, password) {
  if (!password || password.length < 8) {
    throw new Error('Vault passphrase must be at least 8 characters long.');
  }
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(password, salt, 32, SCRYPT_PARAMS);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return JSON.stringify(
    {
      format: FORMAT_VERSION,
      algorithm: 'aes-256-gcm',
      kdf: 'scrypt',
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
      createdAt: new Date().toISOString(),
    },
    null,
    2
  ) + '\n';
}

/**
 * Decrypt a vault envelope back into plaintext.
 * @param {string} envelopeJson
 * @param {string} password
 * @returns {string}
 */
export function decryptText(envelopeJson, password) {
  if (!password) {
    throw new Error('Vault passphrase is required to decrypt.');
  }
  let payload;
  try {
    payload = JSON.parse(envelopeJson);
  } catch {
    throw new Error('Invalid vault file: not valid JSON.');
  }

  if (payload.format !== FORMAT_VERSION || payload.algorithm !== 'aes-256-gcm') {
    throw new Error(`Unsupported vault format: ${payload.format || 'unknown'}`);
  }

  const salt = Buffer.from(payload.salt, 'base64');
  const iv = Buffer.from(payload.iv, 'base64');
  const authTag = Buffer.from(payload.authTag, 'base64');
  const ciphertext = Buffer.from(payload.ciphertext, 'base64');
  const key = crypto.scryptSync(password, salt, 32, SCRYPT_PARAMS);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);

  try {
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext.toString('utf8');
  } catch {
    throw new Error('Decryption failed: invalid passphrase or tampered vault file.');
  }
}

/**
 * Encrypt a `.env` file into `.env.enc`.
 * @param {{ cwd?: string, inputFile?: string, outputFile?: string, password: string }} options
 */
export function encryptEnvFile(options) {
  const cwd = options.cwd ?? process.cwd();
  const inPath = path.resolve(cwd, options.inputFile ?? '.env');
  const outPath = path.resolve(cwd, options.outputFile ?? `${options.inputFile ?? '.env'}.enc`);

  if (!fs.existsSync(inPath)) {
    throw new Error(`Input file not found: ${inPath}`);
  }
  const plaintext = fs.readFileSync(inPath, 'utf8');
  const encrypted = encryptText(plaintext, options.password);
  fs.writeFileSync(outPath, encrypted, 'utf8');
  return { inputPath: inPath, outputPath: outPath, bytes: Buffer.byteLength(encrypted, 'utf8') };
}

/**
 * Decrypt a `.env.enc` vault file into `.env`.
 * @param {{ cwd?: string, inputFile?: string, outputFile?: string, password: string }} options
 */
export function decryptEnvFile(options) {
  const cwd = options.cwd ?? process.cwd();
  const inPath = path.resolve(cwd, options.inputFile ?? '.env.enc');
  const outPath = path.resolve(cwd, options.outputFile ?? '.env');

  if (!fs.existsSync(inPath)) {
    throw new Error(`Vault file not found: ${inPath}`);
  }
  const envelope = fs.readFileSync(inPath, 'utf8');
  const plaintext = decryptText(envelope, options.password);
  fs.writeFileSync(outPath, plaintext, 'utf8');
  return { inputPath: inPath, outputPath: outPath, bytes: Buffer.byteLength(plaintext, 'utf8') };
}
