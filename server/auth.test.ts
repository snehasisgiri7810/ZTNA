import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { ZeroGateAuthStore } from './authStore';
import {
  computeTotp,
  hashPassword,
  signToken,
  verifyPassword,
  verifyToken,
  verifyTotpCode,
} from './crypto';

test('scrypt password hashing verifies valid passwords and rejects invalid ones', () => {
  const hashed = hashPassword('CorrectHorseBatteryStaple!');
  assert.equal(verifyPassword('CorrectHorseBatteryStaple!', hashed), true);
  assert.equal(verifyPassword('WrongPassword!', hashed), false);
  assert.equal(verifyPassword('CorrectHorseBatteryStaple!', 'malformed'), false);
});

test('RFC 6238 TOTP matches standard test vector and rejects out-of-window codes', () => {
  // RFC 6238 SHA1 test vector for ASCII "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
  // At t=59s (59000ms), 6-digit truncation is 287082
  const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const code = computeTotp(rfcSecret, 59_000, 30);
  assert.equal(code, '287082');
  assert.equal(verifyTotpCode(rfcSecret, '287082', 59_000), true);
  assert.equal(verifyTotpCode(rfcSecret, '000000', 59_000), false);
  // 120s later is outside +-1 step window
  assert.equal(verifyTotpCode(rfcSecret, '287082', 180_000), false);
});

test('HMAC token rejects tampered payload and expired tokens', () => {
  const secret = 'test-signing-secret';
  const now = 1_700_000_000_000;
  const token = signToken(
    {
      typ: 'session',
      jti: 'ses_1',
      sub: 'usr_1',
      email: 'a@b.io',
      role: 'employee',
      iat: now,
      exp: now + 60_000,
    },
    secret,
  );
  assert.ok(verifyToken(token, secret, now + 1000));
  assert.equal(verifyToken(token, secret, now + 61_000), null);
  const parts = token.split('.');
  const tampered = `${parts[0]}.${parts[1]}x.${parts[2]}`;
  assert.equal(verifyToken(tampered, secret, now + 1000), null);
});

test('ZeroGate registration -> email verify -> admin approval -> MFA -> session lifecycle', () => {
  const store = new ZeroGateAuthStore('unit-test-secret');
  const reg = store.registerUser({
    email: 'new.user@zerogate.io',
    displayName: 'New User',
    password: 'StrongPassword#2026',
    department: 'Finance',
    ipAddress: '10.0.0.5',
  });
  assert.equal(reg.ok, true);
  if (!reg.ok) return;

  // Cannot log in before email verification
  const beforeVerify = store.loginWithPassword({
    email: 'new.user@zerogate.io',
    password: 'StrongPassword#2026',
    ipAddress: '10.0.0.5',
    userAgent: 'TestAgent',
  });
  assert.equal(beforeVerify.status, 'email_verification_required');

  // Verify email via simulated token
  const verified = store.verifySimulatedEmail('new.user@zerogate.io', reg.verificationToken, '10.0.0.5');
  assert.equal(verified.ok, true);

  // Cannot log in before admin approval
  const beforeApproval = store.loginWithPassword({
    email: 'new.user@zerogate.io',
    password: 'StrongPassword#2026',
    ipAddress: '10.0.0.5',
    userAgent: 'TestAgent',
  });
  assert.equal(beforeApproval.status, 'admin_approval_pending');

  // Admin logs in and passes TOTP
  const adminLogin = store.loginWithPassword({
    email: 'admin@zerogate.io',
    password: 'ZeroGate!Admin2026',
    ipAddress: '10.0.0.1',
    userAgent: 'AdminBrowser',
  });
  assert.equal(adminLogin.status, 'mfa_required');
  assert.ok(adminLogin.challengeToken);

  const demoCode = store.getDemoTotpPreview({ challengeToken: adminLogin.challengeToken });
  assert.ok(demoCode);
  const adminMfa = store.verifyTotpChallenge({
    challengeToken: adminLogin.challengeToken!,
    code: demoCode!.code,
    ipAddress: '10.0.0.1',
    userAgent: 'AdminBrowser',
  });
  assert.equal(adminMfa.status, 'authenticated');
  assert.ok(adminMfa.token);

  const adminCheck = store.validateSession(adminMfa.token!);
  assert.equal(adminCheck.ok, true);
  if (!adminCheck.ok) return;

  // Admin approves new user
  const approved = store.adminUpdateUser(reg.user.id, adminCheck.user, { approvalStatus: 'approved' }, '10.0.0.1');
  assert.equal(approved?.approvalStatus, 'approved');

  // Approved user logs in, receives MFA challenge, enrolls TOTP, and obtains session
  const userLogin = store.loginWithPassword({
    email: 'new.user@zerogate.io',
    password: 'StrongPassword#2026',
    ipAddress: '10.0.0.5',
    userAgent: 'TestAgent',
  });
  assert.equal(userLogin.status, 'mfa_required');
  assert.equal(userLogin.mfaEnrolled, false);
  const setup = store.beginTotpSetup({ challengeToken: userLogin.challengeToken });
  assert.ok(setup);
  const enrollCode = computeTotp(setup!.secret);
  const activated = store.activateTotpSetup({
    challengeToken: userLogin.challengeToken,
    code: enrollCode,
    ipAddress: '10.0.0.5',
    userAgent: 'TestAgent',
  });
  assert.equal(activated.ok, true);
  assert.equal(activated.authResponse?.status, 'authenticated');
  assert.ok(activated.authResponse?.token);
});

test('Brute force lockout, idle timeout, revocation, and audit chain integrity', () => {
  const store = new ZeroGateAuthStore('unit-test-secret-2');
  const now = 1_700_000_000_000;

  for (let i = 0; i < 5; i++) {
    store.loginWithPassword({
      email: 'elena.employee@zerogate.io',
      password: 'WrongPassword!',
      ipAddress: '198.51.100.12',
      userAgent: 'Attacker',
      nowMs: now + i * 1000,
    });
  }

  // 6th attempt even with right password is blocked during lockout window
  const locked = store.loginWithPassword({
    email: 'elena.employee@zerogate.io',
    password: 'ZeroGate!Emp2026',
    ipAddress: '198.51.100.12',
    userAgent: 'Attacker',
    nowMs: now + 10_000,
  });
  assert.equal(locked.challengeToken, undefined);
  assert.match(locked.message, /temporarily locked/i);

  // After lockout expires, login succeeds
  const unlocked = store.loginWithPassword({
    email: 'elena.employee@zerogate.io',
    password: 'ZeroGate!Emp2026',
    ipAddress: '10.0.0.8',
    userAgent: 'Browser',
    nowMs: now + 70_000,
  });
  assert.ok(unlocked.challengeToken);

  const demoOtp = store.getDemoTotpPreview({ challengeToken: unlocked.challengeToken }, now + 70_000);
  const authed = store.verifyTotpChallenge({
    challengeToken: unlocked.challengeToken!,
    code: demoOtp!.code,
    ipAddress: '10.0.0.8',
    userAgent: 'Browser',
    nowMs: now + 70_000,
  });
  assert.equal(authed.status, 'authenticated');
  assert.ok(authed.token && authed.session);

  // Idle timeout check
  const idleExpired = store.validateSession(authed.token!, { nowMs: now + 70_000 + 16 * 60 * 1000 });
  assert.equal(idleExpired.ok, false);
  if (!idleExpired.ok) {
    assert.equal(idleExpired.code, 'SESSION_IDLE_EXPIRED');
  }

  // Simulated mTLS certificate issue & revoke
  const cert = store.issueSimulatedCertForUser(authed.user!.id, '10.0.0.8', now + 70_000);
  assert.ok(cert);
  const certAuth = store.authenticateWithSimulatedCert({
    email: 'elena.employee@zerogate.io',
    serialNumber: cert!.serialNumber,
    ipAddress: '10.0.0.8',
    userAgent: 'Browser',
    nowMs: now + 71_000,
  });
  assert.equal(certAuth.status, 'authenticated');

  store.revokeSimulatedCert(authed.user!.id, cert!.serialNumber, '10.0.0.8');
  const revokedCertAuth = store.authenticateWithSimulatedCert({
    email: 'elena.employee@zerogate.io',
    serialNumber: cert!.serialNumber,
    ipAddress: '10.0.0.8',
    userAgent: 'Browser',
    nowMs: now + 72_000,
  });
  assert.equal(revokedCertAuth.status, 'mfa_required');

  // Verify audit hash chain integrity
  const integrity = store.verifyAuditChain();
  assert.equal(integrity.valid, true);
  assert.ok(integrity.totalRecords >= 5);
});

test('Phase 2 device posture degradation triggers PEP step-up MFA and dynamic revocation', () => {
  const store = new ZeroGateAuthStore('unit-test-secret-phase2');
  const login = store.loginWithPassword({
    email: 'elena.employee@zerogate.io',
    password: 'ZeroGate!Emp2026',
    ipAddress: '10.0.0.15',
    userAgent: 'ThinkPad',
  });
  assert.ok(login.challengeToken);
  const otp = store.getDemoTotpPreview({ challengeToken: login.challengeToken });
  const authed = store.verifyTotpChallenge({
    challengeToken: login.challengeToken!,
    code: otp!.code,
    ipAddress: '10.0.0.15',
    userAgent: 'ThinkPad',
  });
  assert.equal(authed.status, 'authenticated');
  const check = store.validateSession(authed.token!);
  assert.equal(check.ok, true);
  if (!check.ok) return;

  const devices = store.getUserDevices(check.user.id);
  assert.equal(devices.length, 1);

  // Baseline PEP evaluation -> allow
  const baselineEval = store.evaluatePolicyEnforcementPoint({
    session: check.session,
    user: check.user,
    deviceId: devices[0].id,
    scope: 'hr',
    context: {
      ipAddress: '10.0.0.15',
      country: 'US',
      city: 'Seattle',
      hourUtc: 14,
      isNewLocation: false,
      isTorOrVpn: false,
    },
  });
  assert.equal(baselineEval.decision, 'allow');

  // Degrade device via simulated Endpoint Security Agent + risky context -> dynamic revocation
  store.updateDevicePosture({
    deviceId: devices[0].id,
    actorUser: check.user,
    posturePatch: {
      diskEncrypted: false,
      antivirusActive: false,
      patchLevel: 'critical_outdated',
    },
    ipAddress: '10.0.0.15',
  });

  const riskyEval = store.evaluatePolicyEnforcementPoint({
    session: check.session,
    user: check.user,
    deviceId: devices[0].id,
    scope: 'hr',
    context: {
      ipAddress: '185.220.101.4',
      country: 'US',
      city: 'Unknown',
      hourUtc: 3,
      isNewLocation: true,
      isTorOrVpn: true,
    },
  });
  assert.equal(riskyEval.decision, 'deny');
  assert.equal(riskyEval.revokedSession, true);

  // Session token is now immediately rejected by Policy Administrator
  const afterRevoke = store.validateSession(authed.token!);
  assert.equal(afterRevoke.ok, false);
  if (!afterRevoke.ok) {
    assert.equal(afterRevoke.code, 'SESSION_REVOKED');
  }
});

test('Phase 3 SDP hides unauthorized apps, enforces simulated tunnel, and proxies approved requests', () => {
  const store = new ZeroGateAuthStore('unit-test-secret-phase3');

  // Contractor login -> SDP hides all 3 apps
  const contLogin = store.loginWithPassword({
    email: 'carlos.contractor@zerogate.io',
    password: 'ZeroGate!Cont2026',
    ipAddress: '10.0.0.22',
    userAgent: 'Edge',
  });
  assert.ok(contLogin.challengeToken);
  const contOtp = store.getDemoTotpPreview({ challengeToken: contLogin.challengeToken });
  const contAuthed = store.verifyTotpChallenge({
    challengeToken: contLogin.challengeToken!,
    code: contOtp!.code,
    ipAddress: '10.0.0.22',
    userAgent: 'Edge',
  });
  assert.equal(contAuthed.status, 'authenticated');
  const contSession = store.validateSession(contAuthed.token!);
  assert.equal(contSession.ok, true);
  if (!contSession.ok) return;

  const contPortalBefore = store.getPortalState(contSession.user, contSession.session);
  assert.equal(contPortalBefore.visibleApps.length, 0);
  assert.equal(contPortalBefore.hiddenAppCount, 3);

  // Direct proxy probe by contractor before approval -> SDP_UNAUTHORIZED
  const probeDenied = store.proxyAppRequest({
    session: contSession.session,
    user: contSession.user,
    appId: 'finance',
    context: {
      ipAddress: '10.0.0.22',
      country: 'US',
      city: 'Austin',
      hourUtc: 14,
      isNewLocation: false,
      isTorOrVpn: false,
    },
  });
  assert.equal(probeDenied.ok, false);
  if (!probeDenied.ok) {
    assert.equal(probeDenied.code, 'SDP_UNAUTHORIZED');
  }

  // Admin logs in and approves seeded HR request for Carlos
  const adminLogin = store.loginWithPassword({
    email: 'admin@zerogate.io',
    password: 'ZeroGate!Admin2026',
    ipAddress: '10.0.0.1',
    userAgent: 'Chrome',
  });
  const adminOtp = store.getDemoTotpPreview({ challengeToken: adminLogin.challengeToken });
  const adminAuthed = store.verifyTotpChallenge({
    challengeToken: adminLogin.challengeToken!,
    code: adminOtp!.code,
    ipAddress: '10.0.0.1',
    userAgent: 'Chrome',
  });
  const adminCheck = store.validateSession(adminAuthed.token!);
  assert.equal(adminCheck.ok, true);
  if (!adminCheck.ok) return;

  const decided = store.decideAppAccessRequest({
    requestId: 'req_seed_audit_01',
    adminUser: adminCheck.user,
    decision: 'approved',
    ipAddress: '10.0.0.1',
  });
  assert.equal(decided.ok, true);

  // Contractor SDP now exposes HR only (2 apps still hidden)
  const contPortalAfter = store.getPortalState(contSession.user, contSession.session);
  assert.equal(contPortalAfter.visibleApps.length, 1);
  assert.equal(contPortalAfter.visibleApps[0].id, 'hr');
  assert.equal(contPortalAfter.hiddenAppCount, 2);

  // Disconnecting simulated tunnel blocks proxy access even for admin
  store.setTunnelConnected(adminCheck.session.id, adminCheck.user, false, '10.0.0.1');
  const noTunnel = store.proxyAppRequest({
    session: adminCheck.session,
    user: adminCheck.user,
    appId: 'devops',
    context: {
      ipAddress: '10.0.0.1',
      country: 'US',
      city: 'San Francisco',
      hourUtc: 14,
      isNewLocation: false,
      isTorOrVpn: false,
    },
  });
  assert.equal(noTunnel.ok, false);
  if (!noTunnel.ok) {
    assert.equal(noTunnel.code, 'TUNNEL_DISCONNECTED');
  }

  // Reconnecting tunnel allows DevOps proxy and interactive key rotation action
  store.setTunnelConnected(adminCheck.session.id, adminCheck.user, true, '10.0.0.1');
  const proxiedDevops = store.proxyAppRequest({
    session: adminCheck.session,
    user: adminCheck.user,
    appId: 'devops',
    context: {
      ipAddress: '10.0.0.1',
      country: 'US',
      city: 'San Francisco',
      hourUtc: 14,
      isNewLocation: false,
      isTorOrVpn: false,
    },
    action: { actionType: 'rotate_key', targetId: 'dep_auth' },
  });
  assert.equal(proxiedDevops.ok, true);
  if (proxiedDevops.ok) {
    assert.equal(proxiedDevops.data.devopsData?.deployments.find((d) => d.id === 'dep_auth')?.keyRotationAgeDays, 0);
  }
});

test('Phase 4 Attack Simulator, DNS sinkhole, simulated firewall, DLP, and SIEM export enforce Zero Trust controls', async () => {
  const store = new ZeroGateAuthStore('unit-test-secret-phase4');

  // Admin logs in
  const adminLogin = store.loginWithPassword({
    email: 'admin@zerogate.io',
    password: 'ZeroGate!Admin2026',
    ipAddress: '10.0.0.1',
    userAgent: 'Chrome',
  });
  const adminOtp = store.getDemoTotpPreview({ challengeToken: adminLogin.challengeToken });
  const adminAuthed = store.verifyTotpChallenge({
    challengeToken: adminLogin.challengeToken!,
    code: adminOtp!.code,
    ipAddress: '10.0.0.1',
    userAgent: 'Chrome',
  });
  const adminCheck = store.validateSession(adminAuthed.token!);
  assert.equal(adminCheck.ok, true);
  if (!adminCheck.ok) return;

  // Run full-chain Attack Simulator against Elena
  const sim = store.runAttackSimulation({
    scenario: 'full_chain',
    targetEmail: 'elena.employee@zerogate.io',
    adminUser: adminCheck.user,
    ipAddress: '10.0.0.1',
  });
  assert.equal(sim.sessionRevoked, true);
  assert.ok(sim.alertsTriggered.length >= 4);
  assert.ok(sim.alertsTriggered.some((a) => a.category === 'brute_force'));
  assert.ok(sim.alertsTriggered.some((a) => a.category === 'impossible_travel'));
  assert.ok(sim.alertsTriggered.some((a) => a.category === 'dlp_violation'));

  // DNS sinkhole blocks malicious domain
  const dnsRes = store.testSimulatedDnsLookup({
    actorUser: adminCheck.user,
    domain: 'sub.malicious-c2.example',
    ipAddress: '10.0.0.1',
  });
  assert.equal(dnsRes.allowed, false);
  assert.equal(dnsRes.matchedRule?.id, 'dns_c2_01');

  // Simulated firewall drops RU + Tor packet
  const fwRes = store.testSimulatedFirewallPacket({
    actorUser: adminCheck.user,
    context: {
      ipAddress: '185.220.101.99',
      country: 'RU',
      city: 'Moscow',
      hourUtc: 3,
      isNewLocation: true,
      isTorOrVpn: true,
    },
  });
  assert.equal(fwRes.allowed, false);

  // SIEM bundle includes valid chain and alerts
  const bundle = store.buildSiemExportBundle();
  assert.equal(bundle.schema, 'zerogate.siem.v1');
  assert.equal(bundle.integrity.valid, true);
  assert.ok(bundle.alerts.length >= 5);

  // SIEM webhook rejects loopback URLs and allows simulated receiver
  const blockedWebhook = await store.dispatchSiemWebhook({
    targetUrl: 'https://127.0.0.1:9000/siem',
    simulatedReceiver: false,
    adminUser: adminCheck.user,
    ipAddress: '10.0.0.1',
  });
  assert.equal(blockedWebhook.status, 'failed');

  const simWebhook = await store.dispatchSiemWebhook({
    targetUrl: '',
    simulatedReceiver: true,
    adminUser: adminCheck.user,
    ipAddress: '10.0.0.1',
  });
  assert.equal(simWebhook.status, 'simulated');
  assert.equal(simWebhook.httpStatus, 202);
});

test('Interactive Attack Simulator incremental brute force, travel anomaly, and baseline reset preserve audit integrity', () => {
  const store = new ZeroGateAuthStore('unit-test-secret-sim-live');

  const adminLogin = store.loginWithPassword({
    email: 'admin@zerogate.io',
    password: 'ZeroGate!Admin2026',
    ipAddress: '10.0.0.1',
    userAgent: 'Chrome',
  });
  const adminOtp = store.getDemoTotpPreview({ challengeToken: adminLogin.challengeToken });
  const adminAuthed = store.verifyTotpChallenge({
    challengeToken: adminLogin.challengeToken!,
    code: adminOtp!.code,
    ipAddress: '10.0.0.1',
    userAgent: 'Chrome',
  });
  const adminCheck = store.validateSession(adminAuthed.token!);
  assert.equal(adminCheck.ok, true);
  if (!adminCheck.ok) return;

  // Baseline snapshot for Elena
  const baseSnap = store.getAttackSimulatorTargetState('elena.employee@zerogate.io');
  assert.equal(baseSnap.device?.postureScore, 100);
  assert.equal(baseSnap.user.failedLoginAttempts, 0);
  assert.equal(baseSnap.pepVerdicts.find((v) => v.appId === 'hr')?.decision, 'allow');

  // Step 5 incremental failed logins -> alert at 3, lockout at 5
  for (let i = 1; i <= 5; i++) {
    const step = store.runAttackSimulation({
      scenario: 'brute_force_attempt',
      targetEmail: 'elena.employee@zerogate.io',
      adminUser: adminCheck.user,
      ipAddress: '10.0.0.1',
    });
    assert.equal(step.targetSnapshot?.user.failedLoginAttempts, i);
  }
  const lockedSnap = store.getAttackSimulatorTargetState('elena.employee@zerogate.io');
  assert.ok(lockedSnap.user.lockedUntil && lockedSnap.user.lockedUntil > Date.now());
  assert.equal(lockedSnap.pepVerdicts.find((v) => v.appId === 'hr')?.decision, 'deny');

  // Trigger custom impossible travel + risky device
  const travelRes = store.runAttackSimulation({
    scenario: 'impossible_travel',
    targetEmail: 'elena.employee@zerogate.io',
    travelConfig: {
      fromCountry: 'US',
      toCountry: 'KP',
      city: 'Pyongyang',
      ipAddress: '175.45.176.8',
      isTorOrVpn: false,
      hourUtc: 2,
    },
    adminUser: adminCheck.user,
    ipAddress: '10.0.0.1',
  });
  assert.equal(travelRes.targetSnapshot?.activeContext.country, 'KP');
  assert.equal(travelRes.sessionRevoked, true);
  assert.equal(travelRes.targetSnapshot?.activeSession?.status, 'revoked');

  // Subsequent DLP probe after revocation must keep session status revoked
  const dlpAfterRevoke = store.runAttackSimulation({
    scenario: 'dlp_exfiltration',
    targetEmail: 'elena.employee@zerogate.io',
    adminUser: adminCheck.user,
    ipAddress: '10.0.0.1',
  });
  assert.equal(dlpAfterRevoke.targetSnapshot?.activeSession?.status, 'revoked');

  // Restore baseline -> posture 100/100, failedLoginAttempts 0, US context, active clean session, HR allowed
  const resetSnap = store.resetAttackSimulatorTarget({
    targetEmail: 'elena.employee@zerogate.io',
    adminUser: adminCheck.user,
    ipAddress: '10.0.0.1',
  });
  assert.equal(resetSnap.device?.postureScore, 100);
  assert.equal(resetSnap.user.failedLoginAttempts, 0);
  assert.equal(resetSnap.user.lockedUntil, null);
  assert.equal(resetSnap.activeContext.country, 'US');
  assert.equal(resetSnap.activeSession?.status, 'active');
  assert.equal(resetSnap.pepVerdicts.find((v) => v.appId === 'hr')?.decision, 'allow');

  assert.equal(store.verifyAuditChain().valid, true);
});

test('Phase 5 durable snapshot persistence and live event subscription work across store restarts', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zerogate-persist-test-'));
  const snapshotPath = path.join(tempDir, 'state.json');

  try {
    const store1 = new ZeroGateAuthStore({ persistenceFilePath: snapshotPath });
    const receivedTypes: string[] = [];
    const unsubscribe = store1.subscribeEvents((evt) => {
      receivedTypes.push(evt.type);
    });

    const loginChallenge = store1.loginWithPassword({
      email: 'admin@zerogate.io',
      password: 'ZeroGate!Admin2026',
      ipAddress: '10.0.0.5',
      userAgent: 'TestAgent',
    });
    const code = computeTotp('JBSWY3DPEHPK3PXP');
    const authed = store1.verifyTotpChallenge({
      challengeToken: loginChallenge.challengeToken!,
      code,
      ipAddress: '10.0.0.5',
      userAgent: 'TestAgent',
    });
    assert.equal(authed.status, 'authenticated');
    const check = store1.validateSession(authed.token!);
    assert.equal(check.ok, true);
    if (!check.ok) return;

    const updatedPol = store1.updatePolicy(
      'pol_finance_core',
      check.user,
      { minPostureScore: 92 },
      '10.0.0.5',
    );
    assert.equal(updatedPol?.minPostureScore, 92);

    store1.revokeSession(check.session.id, check.user.id, 'Unit test revoke', '10.0.0.5');
    unsubscribe();
    store1.persistNow();

    assert.equal(receivedTypes.includes('policy_updated'), true);
    assert.equal(receivedTypes.includes('session_revoked'), true);
    assert.equal(receivedTypes.includes('audit'), true);

    // Reload into a brand-new ZeroGateAuthStore instance
    const store2 = new ZeroGateAuthStore({ persistenceFilePath: snapshotPath });
    const reloadedPolicy = store2.getPolicies().find((p) => p.id === 'pol_finance_core');
    assert.equal(reloadedPolicy?.minPostureScore, 92);
    assert.equal(store2.verifyAuditChain().valid, true);
    const recheck = store2.validateSession(authed.token!);
    assert.equal(recheck.ok, false);
    if (!recheck.ok) {
      assert.equal(recheck.code, 'SESSION_REVOKED');
    }
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Phase 6 analytics overview aggregates access requests, policy violations, and live trust trends', () => {
  const store = new ZeroGateAuthStore('unit-test-analytics-secret');

  const adminLogin = store.loginWithPassword({
    email: 'admin@zerogate.io',
    password: 'ZeroGate!Admin2026',
    ipAddress: '10.0.0.10',
    userAgent: 'AnalyticsTest',
  });
  const adminOtp = store.getDemoTotpPreview({ challengeToken: adminLogin.challengeToken });
  const adminAuthed = store.verifyTotpChallenge({
    challengeToken: adminLogin.challengeToken!,
    code: adminOtp!.code,
    ipAddress: '10.0.0.10',
    userAgent: 'AnalyticsTest',
  });
  const adminCheck = store.validateSession(adminAuthed.token!);
  assert.equal(adminCheck.ok, true);
  if (!adminCheck.ok) return;

  const initial7d = store.getAnalyticsOverview(adminCheck.user, '7d');
  assert.equal(initial7d.range, '7d');
  assert.ok(initial7d.trustTrend.length >= 5);
  assert.equal(initial7d.appAccessBreakdown.length, 3);
  assert.ok(initial7d.summary.totalAppRequests >= 1);
  assert.ok(initial7d.summary.totalPolicyViolations > 0);

  const range30d = store.getAnalyticsOverview(adminCheck.user, '30d');
  assert.ok(range30d.trustTrend.length >= initial7d.trustTrend.length);

  // Trigger a live posture drop & PEP evaluation -> updates trust trend and violation log
  const devices = store.getAllDevicesForAdmin();
  const targetDevice = devices[0];
  assert.ok(targetDevice);
  store.updateDevicePosture({
    deviceId: targetDevice.id,
    actorUser: adminCheck.user,
    posturePatch: { diskEncrypted: false, patchLevel: 'critical_outdated' },
    ipAddress: '10.0.0.10',
  });

  const updated7d = store.getAnalyticsOverview(adminCheck.user, '7d');
  assert.ok(updated7d.trustTrend.length >= initial7d.trustTrend.length + 1);
  assert.ok(updated7d.summary.totalPolicyViolations > initial7d.summary.totalPolicyViolations);
  assert.ok(updated7d.recentViolations.some((v) => v.source === 'ENDPOINT_AGENT_POSTURE_UPDATED'));
});






