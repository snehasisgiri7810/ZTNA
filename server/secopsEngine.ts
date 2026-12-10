import net from 'node:net';
import type { DlpFinding, DlpInspectionResult, ThreatSeverity } from '../shared/types';

interface DlpPatternSpec {
  name: string;
  severity: ThreatSeverity;
  regex: RegExp;
  mask: (raw: string) => string;
}

const DLP_PATTERNS: DlpPatternSpec[] = [
  {
    name: 'US Social Security Number (SSN)',
    severity: 'high',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    mask: (raw) => `***-**-${raw.slice(-4)}`,
  },
  {
    name: 'Payment Card Number (PAN)',
    severity: 'high',
    regex: /\b(?:\d[ -]*?){13,16}\b/g,
    mask: (raw) => {
      const digits = raw.replace(/\D/g, '');
      return `****-****-****-${digits.slice(-4)}`;
    },
  },
  {
    name: 'Cloud Access Key (AWS/API Key)',
    severity: 'critical',
    regex: /\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,})\b/g,
    mask: (raw) => `${raw.slice(0, 6)}...${raw.slice(-4)}`,
  },
  {
    name: 'Private Key Material (PEM)',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    mask: () => '-----BEGIN [REDACTED] PRIVATE KEY-----',
  },
  {
    name: 'Corporate IBAN / Treasury Account',
    severity: 'medium',
    regex: /\b[A-Z]{2}\d{2}[A-Z0-9]{10,26}\b/g,
    mask: (raw) => `${raw.slice(0, 4)}••••${raw.slice(-4)}`,
  },
];

function passesLuhnOrCardShape(candidate: string): boolean {
  const digits = candidate.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 16) return false;
  // Reject obvious timestamps or sequential zeroes
  if (/^0+$/.test(digits)) return false;
  let sum = 0;
  let doubleNext = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (doubleNext) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    doubleNext = !doubleNext;
  }
  return sum % 10 === 0;
}

export function inspectTrafficForDlp(payload: string, nowMs = Date.now()): DlpInspectionResult {
  const findings: DlpFinding[] = [];
  const text = payload.slice(0, 16_000);

  for (const spec of DLP_PATTERNS) {
    const matches = Array.from(text.matchAll(spec.regex)).map((m) => m[0]);
    const validMatches =
      spec.name === 'Payment Card Number (PAN)' ? matches.filter(passesLuhnOrCardShape) : matches;

    if (validMatches.length > 0) {
      findings.push({
        patternName: spec.name,
        severity: spec.severity,
        matchCount: validMatches.length,
        maskedSample: spec.mask(validMatches[0]),
      });
    }
  }

  return {
    clean: findings.length === 0,
    findings,
    inspectedAt: nowMs,
    payloadLength: text.length,
  };
}

function isPrivateOrBlockedIp(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (
    clean === 'localhost' ||
    clean === '0.0.0.0' ||
    clean === '::1' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal')
  ) {
    return true;
  }

  const ipType = net.isIP(clean);
  if (ipType === 4) {
    const parts = clean.split('.').map(Number);
    const [a, b] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  if (ipType === 6) {
    if (clean === '::1' || clean.startsWith('fc') || clean.startsWith('fd') || clean.startsWith('fe80:')) {
      return true;
    }
  }
  return false;
}

export function validateSiemWebhookUrl(rawUrl: string): { ok: true; url: URL } | { ok: false; reason: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, reason: 'Webhook URL is required.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'Invalid webhook URL syntax.' };
  }

  if (parsed.protocol !== 'https:') {
    return { ok: false, reason: 'SIEM webhook URL must use HTTPS.' };
  }

  if (!parsed.hostname || isPrivateOrBlockedIp(parsed.hostname)) {
    return {
      ok: false,
      reason: 'Webhook target host cannot be loopback, private RFC1918, link-local metadata, or internal domain.',
    };
  }

  return { ok: true, url: parsed };
}

export function detectImpossibleTravel(params: {
  previousCountry?: string;
  previousSeenAt?: number;
  currentCountry: string;
  currentSeenAt: number;
  windowMs?: number;
}): boolean {
  if (!params.previousCountry || !params.previousSeenAt) return false;
  if (params.previousCountry === params.currentCountry) return false;
  const threshold = params.windowMs ?? 60 * 60 * 1000; // 1 hour cross-country jump
  return params.currentSeenAt - params.previousSeenAt <= threshold;
}
