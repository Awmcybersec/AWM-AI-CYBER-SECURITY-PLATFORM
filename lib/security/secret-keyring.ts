import crypto from 'node:crypto';

const BACKUP_MAGIC = Buffer.from('AWMBKUP1', 'ascii');
const BACKUP_FORMAT_VERSION = 1;
const BACKUP_HEADER_LENGTH = 65;
const BACKUP_TAG_LENGTH = 16;
const BACKUP_IV_LENGTH = 12;
const BACKUP_DIGEST_LENGTH = 32;

export function getActiveSecretKeyVersion(): number {
  const raw = process.env.AWM_SECRET_KEY_VERSION ?? '1';
  if (!/^[1-9]\d*$/.test(raw)) {
    throw new Error('SECRET_KEY_VERSION_INVALID: AWM_SECRET_KEY_VERSION must be a positive integer.');
  }
  const version = Number(raw);
  if (!Number.isSafeInteger(version)) {
    throw new Error('SECRET_KEY_VERSION_INVALID: AWM_SECRET_KEY_VERSION is outside the supported range.');
  }
  return version;
}

function parseSecretKeyMaterial(raw?: string | null): Buffer | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  if (/^[A-Za-z0-9+/]{43}=?$/.test(trimmed)) {
    const decoded = Buffer.from(trimmed, 'base64');
    if (decoded.length === 32) return decoded;
  }
  if (Buffer.byteLength(trimmed, 'utf8') >= 32) {
    return crypto.createHash('sha256').update(trimmed, 'utf8').digest();
  }
  return null;
}

export function resolveSecretKeyForVersion(version: number): Buffer | null {
  if (!Number.isSafeInteger(version) || version < 1) return null;
  const activeVersion = getActiveSecretKeyVersion();
  if (version === activeVersion) {
    const activeKey = parseSecretKeyMaterial(process.env.AWM_SECRET_KEY);
    if (activeKey) return activeKey;
  }
  return parseSecretKeyMaterial(process.env[`AWM_SECRET_KEY_V${version}`]);
}

export function getAwmSecretKeyStatus(): {
  configured: boolean;
  activeVersion: number;
  error?: string;
} {
  try {
    const activeVersion = getActiveSecretKeyVersion();
    if (resolveSecretKeyForVersion(activeVersion)) return { configured: true, activeVersion };
    return {
      configured: false,
      activeVersion,
      error:
        'NOT CONFIGURED (503): AWM_SECRET_KEY (at least 32 characters, 64-character hex, or 32-byte base64) is required.',
    };
  } catch (error) {
    return {
      configured: false,
      activeVersion: 0,
      error: error instanceof Error ? error.message : 'Secret key configuration is invalid.',
    };
  }
}

export function encryptProviderSecret(plaintext: string): string {
  const activeVersion = getActiveSecretKeyVersion();
  const key = resolveSecretKeyForVersion(activeVersion);
  if (!key) {
    throw new Error(
      `TELECOM_KEY_UNCONFIGURED: ${getAwmSecretKeyStatus().error || 'Active secret key is unavailable.'}`
    );
  }
  const iv = crypto.randomBytes(BACKUP_IV_LENGTH);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return JSON.stringify({
    v: 1,
    keyVersion: activeVersion,
    alg: 'aes-256-gcm',
    iv: iv.toString('hex'),
    tag: cipher.getAuthTag().toString('hex'),
    ciphertext: encrypted.toString('hex'),
  });
}

export function decryptProviderSecret(encryptedJson: string, fallbackVersion = 1): string {
  let parsed: {
    alg?: string;
    keyVersion?: number;
    iv?: string;
    tag?: string;
    ciphertext?: string;
  };
  try {
    parsed = JSON.parse(encryptedJson) as typeof parsed;
  } catch {
    throw new Error('Malformed encrypted provider secret envelope.');
  }

  if (
    parsed.alg !== 'aes-256-gcm' ||
    typeof parsed.iv !== 'string' ||
    !/^[0-9a-f]{24}$/i.test(parsed.iv) ||
    typeof parsed.tag !== 'string' ||
    !/^[0-9a-f]{32}$/i.test(parsed.tag) ||
    typeof parsed.ciphertext !== 'string' ||
    !/^(?:[0-9a-f]{2})*$/i.test(parsed.ciphertext)
  ) {
    throw new Error('Malformed encrypted provider secret envelope.');
  }
  if (
    parsed.keyVersion !== undefined &&
    (!Number.isSafeInteger(parsed.keyVersion) || Number(parsed.keyVersion) < 1)
  ) {
    throw new Error('Malformed encrypted provider secret key version.');
  }
  const keyVersion = parsed.keyVersion === undefined ? fallbackVersion : Number(parsed.keyVersion);
  const key = resolveSecretKeyForVersion(keyVersion);
  if (!key) {
    throw new Error(`TELECOM_KEY_UNCONFIGURED: Missing decryption key material for key version ${keyVersion}.`);
  }
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(parsed.iv, 'hex'));
    decipher.setAuthTag(Buffer.from(parsed.tag, 'hex'));
    return Buffer.concat([
      decipher.update(Buffer.from(parsed.ciphertext, 'hex')),
      decipher.final(),
    ]).toString('utf8');
  } catch {
    throw new Error(`SECRET_DECRYPTION_FAILED: Encrypted data authentication failed for key version ${keyVersion}.`);
  }
}

export function encryptBackupArtifact(plaintext: Buffer): Buffer {
  const activeVersion = getActiveSecretKeyVersion();
  const key = resolveSecretKeyForVersion(activeVersion);
  if (!key) {
    throw new Error(
      `BACKUP_KEY_UNAVAILABLE: ${getAwmSecretKeyStatus().error || 'Active secret key is unavailable.'}`
    );
  }
  if (activeVersion > 0xffffffff) {
    throw new Error('BACKUP_KEY_VERSION_UNSUPPORTED: Active key version cannot be encoded.');
  }

  const iv = crypto.randomBytes(BACKUP_IV_LENGTH);
  const digest = crypto.createHash('sha256').update(plaintext).digest();
  const header = Buffer.alloc(BACKUP_HEADER_LENGTH);
  BACKUP_MAGIC.copy(header, 0);
  header.writeUInt8(BACKUP_FORMAT_VERSION, 8);
  header.writeUInt32BE(activeVersion, 9);
  header.writeBigUInt64BE(BigInt(plaintext.byteLength), 13);
  iv.copy(header, 21);
  digest.copy(header, 33);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.concat([header, Buffer.from('awm-sqlite-backup', 'ascii')]));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([header, cipher.getAuthTag(), ciphertext]);
}

export function decryptBackupArtifact(artifact: Buffer): {
  plaintext: Buffer;
  keyVersion: number;
  sha256: string;
} {
  const minimumLength = BACKUP_HEADER_LENGTH + BACKUP_TAG_LENGTH;
  if (
    artifact.byteLength < minimumLength ||
    !artifact.subarray(0, BACKUP_MAGIC.byteLength).equals(BACKUP_MAGIC)
  ) {
    throw new Error('BACKUP_FORMAT_INVALID: Encrypted backup header is missing or malformed.');
  }
  const formatVersion = artifact.readUInt8(8);
  if (formatVersion !== BACKUP_FORMAT_VERSION) {
    throw new Error(`BACKUP_FORMAT_UNSUPPORTED: Encrypted backup format version ${formatVersion} is unsupported.`);
  }

  const keyVersion = artifact.readUInt32BE(9);
  const plaintextLength = artifact.readBigUInt64BE(13);
  if (plaintextLength > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error('BACKUP_SIZE_INVALID: Encrypted backup declares an unsupported size.');
  }
  const expectedLength = minimumLength + Number(plaintextLength);
  if (artifact.byteLength !== expectedLength) {
    throw new Error('BACKUP_SIZE_INVALID: Encrypted backup length does not match its authenticated metadata.');
  }

  const key = resolveSecretKeyForVersion(keyVersion);
  if (!key) {
    throw new Error(`BACKUP_KEY_UNAVAILABLE: Missing decryption key material for key version ${keyVersion}.`);
  }

  const header = artifact.subarray(0, BACKUP_HEADER_LENGTH);
  const iv = artifact.subarray(21, 21 + BACKUP_IV_LENGTH);
  const digest = artifact.subarray(33, 33 + BACKUP_DIGEST_LENGTH);
  const tag = artifact.subarray(BACKUP_HEADER_LENGTH, minimumLength);
  const ciphertext = artifact.subarray(minimumLength);
  let plaintext: Buffer;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.concat([header, Buffer.from('awm-sqlite-backup', 'ascii')]));
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('BACKUP_AUTHENTICATION_FAILED: Encrypted backup authentication failed.');
  }

  const actualDigest = crypto.createHash('sha256').update(plaintext).digest();
  if (plaintext.byteLength !== Number(plaintextLength) || !crypto.timingSafeEqual(digest, actualDigest)) {
    throw new Error('BACKUP_INTEGRITY_FAILED: Decrypted backup size or digest does not match.');
  }
  return { plaintext, keyVersion, sha256: actualDigest.toString('hex') };
}
