import crypto from 'node:crypto';
import type { AuthMethod, SimulatedClientCert, UserRole } from '../shared/types';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function base32Encode(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';

  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(input: string): Buffer {
  const clean = input.toUpperCase().replace(/=+$/g, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (const char of clean) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) {
      throw new Error('Invalid Base32 character');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

export function generateTotpSecret(byteLength = 20): string {
  return base32Encode(crypto.randomBytes(byteLength));
}

export function generateTotpUri(email: string, issuer: string, secret: string): string {
  const label = encodeURIComponent(`${issuer}:${email}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

export function computeTotp(secret: string, timestampMs = Date.now(), stepSeconds = 30): string {
  const key = base32Decode(secret);
  const counter = Math.floor(timestampMs / 1000 / stepSeconds);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));

  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const otp = binary % 1_000_000;
  return otp.toString().padStart(6, '0');
}

export function verifyTotpCode(
  secret: string,
  code: string,
  timestampMs = Date.now(),
  windowSteps = 1,
  stepSeconds = 30,
): boolean {
  const normalized = code.trim();
  if (!/^\d{6}$/.test(normalized)) return false;

  for (let offset = -windowSteps; offset <= windowSteps; offset++) {
    const candidate = computeTotp(secret, timestampMs + offset * stepSeconds * 1000, stepSeconds);
    const a = Buffer.from(candidate, 'utf8');
    const b = Buffer.from(normalized, 'utf8');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return true;
    }
  }
  return false;
}

export interface SignedTokenClaims {
  typ: 'session' | 'challenge';
  jti: string;
  sub: string;
  email: string;
  role: UserRole;
  amr?: AuthMethod[];
  iat: number;
  exp: number;
}

export function signToken(claims: SignedTokenClaims, secret: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const signingInput = `${header}.${payload}`;
  const sig = crypto.createHmac('sha256', secret).update(signingInput).digest('base64url');
  return `${signingInput}.${sig}`;
}

export function verifyToken(token: string, secret: string, nowMs = Date.now()): SignedTokenClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  if (!header || !payload || !sig) return null;

  const expectedSig = crypto.createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as SignedTokenClaims;
    if (!decoded || typeof decoded.exp !== 'number' || typeof decoded.sub !== 'number' && typeof decoded.sub !== 'string') {
      return null;
    }
    if (nowMs >= decoded.exp) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

export function computeAuditHash(
  prevHash: string,
  entry: { seq: number; timestamp: number; userId: string; action: string; outcome: string; detail: string },
): string {
  const canonical = `${prevHash}|${entry.seq}|${entry.timestamp}|${entry.userId}|${entry.action}|${entry.outcome}|${entry.detail}`;
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function issueSimulatedClientCert(
  subjectEmail: string,
  role: UserRole,
  nowMs = Date.now(),
): SimulatedClientCert {
  const serialNumber = crypto.randomBytes(12).toString('hex').toUpperCase();
  const issuedAt = nowMs;
  const expiresAt = nowMs + 90 * 24 * 60 * 60 * 1000;
  const fingerprintSha256 = crypto
    .createHash('sha256')
    .update(`ZEROGATE-SIM-CERT|${serialNumber}|${subjectEmail}|${role}|${issuedAt}`)
    .digest('hex')
    .toUpperCase();

  return {
    serialNumber,
    subjectCn: subjectEmail,
    issuerCn: 'ZeroGate Internal Root CA (SIMULATED)',
    fingerprintSha256,
    issuedAt,
    expiresAt,
    revoked: false,
  };
}

export function isSimulatedCertValid(cert: SimulatedClientCert, nowMs = Date.now()): boolean {
  return !cert.revoked && nowMs >= cert.issuedAt && nowMs < cert.expiresAt;
}
