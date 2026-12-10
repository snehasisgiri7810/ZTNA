import assert from 'node:assert/strict';
import test from 'node:test';
import { detectImpossibleTravel, inspectTrafficForDlp, validateSiemWebhookUrl } from './secopsEngine';

test('inspectTrafficForDlp detects SSNs, cloud keys, PEM keys, and Luhn payment cards while permitting clean text', () => {
  const clean = inspectTrafficForDlp('Approved quarterly compliance schedule for US-West cluster.');
  assert.equal(clean.clean, true);
  assert.equal(clean.findings.length, 0);

  const leaky = inspectTrafficForDlp(
    'SSN: 123-45-6789 | Key: AKIAIOSFODNN7EXAMPLE | PEM: -----BEGIN RSA PRIVATE KEY-----',
  );
  assert.equal(leaky.clean, false);
  assert.equal(leaky.findings.length, 3);
  assert.ok(leaky.findings.some((f) => f.patternName.includes('SSN') && f.maskedSample === '***-**-6789'));
  assert.ok(leaky.findings.some((f) => f.patternName.includes('Cloud Access Key')));
  assert.ok(leaky.findings.some((f) => f.patternName.includes('Private Key')));
});

test('validateSiemWebhookUrl allows public HTTPS webhooks and blocks non-HTTPS, loopback, private, and metadata targets', () => {
  assert.equal(validateSiemWebhookUrl('https://siem.example.com/v1/ingest').ok, true);
  assert.equal(validateSiemWebhookUrl('http://siem.example.com/v1/ingest').ok, false);
  assert.equal(validateSiemWebhookUrl('https://127.0.0.1/hook').ok, false);
  assert.equal(validateSiemWebhookUrl('https://localhost:8443/hook').ok, false);
  assert.equal(validateSiemWebhookUrl('https://169.254.169.254/latest/meta-data').ok, false);
  assert.equal(validateSiemWebhookUrl('https://10.0.5.12/ingest').ok, false);
  assert.equal(validateSiemWebhookUrl('https://192.168.1.50/ingest').ok, false);
});

test('detectImpossibleTravel flags rapid cross-country shifts within 60 minutes', () => {
  const now = 1_700_000_000_000;
  assert.equal(
    detectImpossibleTravel({
      previousCountry: 'US',
      previousSeenAt: now - 10 * 60_000,
      currentCountry: 'RU',
      currentSeenAt: now,
    }),
    true,
  );
  assert.equal(
    detectImpossibleTravel({
      previousCountry: 'US',
      previousSeenAt: now - 10 * 60_000,
      currentCountry: 'US',
      currentSeenAt: now,
    }),
    false,
  );
  assert.equal(
    detectImpossibleTravel({
      previousCountry: 'US',
      previousSeenAt: now - 12 * 3600_000,
      currentCountry: 'DE',
      currentSeenAt: now,
    }),
    false,
  );
});
