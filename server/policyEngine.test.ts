import assert from 'node:assert/strict';
import test from 'node:test';
import type { AccessContext, DevicePosture, RegisteredDevice, ZeroTrustPolicy } from '../shared/types';
import { assessDevicePosture, assessRiskScore, evaluateZeroTrustPolicy } from './policyEngine';

const healthyPosture: DevicePosture = {
  os: 'macOS',
  osVersion: '15.2',
  browser: 'Chrome',
  browserVersion: '132',
  diskEncrypted: true,
  antivirusActive: true,
  antivirusUpdated: true,
  patchLevel: 'current',
  firewallEnabled: true,
  screenLockEnabled: true,
  managedDevice: true,
};

const baseContext: AccessContext = {
  ipAddress: '203.0.113.10',
  country: 'US',
  city: 'San Francisco',
  hourUtc: 14,
  isNewLocation: false,
  isTorOrVpn: false,
};

const basePolicy: ZeroTrustPolicy = {
  id: 'pol_test',
  name: 'Test Global Policy',
  description: 'Baseline Zero Trust test policy',
  targetScope: 'global',
  allowedRoles: ['admin', 'employee'],
  requireManagedDevice: true,
  minPostureScore: 70,
  requireDiskEncryption: true,
  requireAntivirus: true,
  allowedCountries: ['US', 'CA', 'DE', 'JP'],
  businessHoursOnly: true,
  stepUpRiskThreshold: 35,
  denyRiskThreshold: 70,
  enabled: true,
  updatedAt: 1_700_000_000_000,
};

test('assessDevicePosture scores healthy devices 100 and penalizes encryption, AV, and patch deficits', () => {
  const healthy = assessDevicePosture(healthyPosture);
  assert.equal(healthy.postureScore, 100);
  assert.equal(healthy.trustLevel, 'trusted');

  const degraded = assessDevicePosture({
    ...healthyPosture,
    diskEncrypted: false,
    antivirusActive: false,
    patchLevel: 'critical_outdated',
  });
  assert.equal(degraded.postureScore, 15);
  assert.equal(degraded.trustLevel, 'untrusted');
  assert.ok(degraded.findings.length >= 3);
});

test('evaluateZeroTrustPolicy returns allow, require_mfa, and deny based on RBAC, posture, and risk score', () => {
  const device: RegisteredDevice = {
    id: 'dev_1',
    userId: 'usr_1',
    name: 'Workstation',
    fingerprint: 'fp_1',
    posture: healthyPosture,
    postureScore: 100,
    trustLevel: 'trusted',
    findings: [],
    simulatedAgentActive: true,
    registeredAt: 1_700_000_000_000,
    lastCheckedAt: 1_700_000_000_000,
  };

  // 1. Healthy employee -> allow
  const allowRes = evaluateZeroTrustPolicy({
    user: { role: 'employee', failedLoginAttempts: 0 },
    session: { authMethods: ['password', 'totp'], stepUpRequired: false },
    device,
    context: baseContext,
    policy: basePolicy,
  });
  assert.equal(allowRes.decision, 'allow');
  assert.equal(allowRes.riskScore, 0);

  // 2. New location + off-hours + Tor/VPN? Wait: new location (+18) + off-hours (+15) + behind_30d (-15 posture => +8 risk) = 41 -> require_mfa!
  const behindPosture = { ...healthyPosture, patchLevel: 'behind_30d' as const };
  const behindAssessed = assessDevicePosture(behindPosture);
  const stepUpRes = evaluateZeroTrustPolicy({
    user: { role: 'employee', failedLoginAttempts: 0 },
    session: { authMethods: ['password', 'totp'], stepUpRequired: false },
    device: { ...device, posture: behindPosture, postureScore: behindAssessed.postureScore, trustLevel: behindAssessed.trustLevel },
    context: { ...baseContext, isNewLocation: true, hourUtc: 2 },
    policy: basePolicy,
  });
  assert.equal(stepUpRes.decision, 'require_mfa');
  assert.equal(stepUpRes.stepUpTriggered, true);
  assert.ok(stepUpRes.riskScore >= 35 && stepUpRes.riskScore < 70);

  // 3. Disallowed role (contractor) -> deny
  const rbacDeny = evaluateZeroTrustPolicy({
    user: { role: 'contractor', failedLoginAttempts: 0 },
    session: { authMethods: ['password', 'totp'], stepUpRequired: false },
    device,
    context: baseContext,
    policy: basePolicy,
  });
  assert.equal(rbacDeny.decision, 'deny');

  // 4. Unencrypted disk + Tor + disallowed country -> deny & revokedSession
  const criticalRisk = assessRiskScore({
    user: { role: 'employee', failedLoginAttempts: 3 },
    session: { authMethods: ['password'], stepUpRequired: false } as unknown as { authMethods: ['password'] },
    device: { ...device, posture: { ...healthyPosture, diskEncrypted: false }, postureScore: 70 },
    context: { ...baseContext, country: 'RU', isTorOrVpn: true, isNewLocation: true },
    policy: basePolicy,
  });
  assert.equal(criticalRisk.riskScore, 100);
});
