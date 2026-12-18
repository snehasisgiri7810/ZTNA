import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import QRCode from 'qrcode';
import { createServer as createViteServer } from 'vite';
import { ZeroGateAuthStore } from './server/authStore';
import { verifyFirebaseIdToken } from './server/firebaseVerify';
import {
  GeminiUnavailableError,
  generatePolicyDraftFromPrompt,
  generateSecOpsTriageBrief,
} from './server/geminiSecops';
import type {
  AccessContext,
  ApprovalStatus,
  AttackScenarioType,
  DevicePosture,
  DnsBlockRule,
  InternalAppId,
  PatchLevel,
  PolicyScope,
  UserRole,
} from './shared/types';

const PORT = 3000;
const authStore = new ZeroGateAuthStore({
  persistenceFilePath: path.resolve(process.cwd(), '.zerogate-data', 'state.json'),
});

function getClientIp(req: express.Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim().slice(0, 64);
  }
  return (req.ip || '127.0.0.1').slice(0, 64);
}

function getBearerToken(req: express.Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  return header.slice(7).trim() || null;
}

interface AuthedRequest extends express.Request {
  zgAuth?: Extract<ReturnType<ZeroGateAuthStore['validateSession']>, { ok: true }>;
}

function requireZeroGateSession(touchActivity = true) {
  return (req: AuthedRequest, res: express.Response, next: express.NextFunction) => {
    const token = getBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'MISSING_TOKEN', message: 'ZeroGate bearer session token required.' });
      return;
    }
    const check = authStore.validateSession(token, { touchActivity });
    if (!check.ok) {
      res.status(401).json({ error: check.code, message: check.message });
      return;
    }
    req.zgAuth = check;
    next();
  };
}

function requireAdminRole(req: AuthedRequest, res: express.Response, next: express.NextFunction) {
  if (!req.zgAuth || req.zgAuth.user.role !== 'admin') {
    res.status(403).json({ error: 'FORBIDDEN_ROLE', message: 'Administrator role required by Zero Trust policy.' });
    return;
  }
  next();
}

export function createApp() {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '256kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'ZeroGate', phase: 4, ztnaCore: 'enforcing' });
  });

  app.get('/api/auth/demo-directory', (_req, res) => {
    res.json({ accounts: authStore.getDemoDirectory() });
  });

  app.post('/api/auth/register', (req, res) => {
    const body = req.body as Record<string, unknown>;
    if (
      typeof body?.email !== 'string' ||
      typeof body?.displayName !== 'string' ||
      typeof body?.password !== 'string'
    ) {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Email, display name, and password are required.' });
      return;
    }

    const result = authStore.registerUser({
      email: body.email,
      displayName: body.displayName,
      password: body.password,
      department: typeof body.department === 'string' ? body.department : 'External',
      ipAddress: getClientIp(req),
    });

    if (!result.ok) {
      res.status(400).json({ error: 'REGISTRATION_FAILED', message: result.error });
      return;
    }

    res.status(201).json({
      user: result.user,
      simulatedVerificationToken: result.verificationToken,
      message: 'Account created. Complete simulated email verification and wait for Admin approval.',
    });
  });

  app.post('/api/auth/verify-email', (req, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.email !== 'string' || typeof body?.token !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Email and verification token are required.' });
      return;
    }
    const result = authStore.verifySimulatedEmail(body.email, body.token, getClientIp(req));
    if (!result.ok) {
      res.status(400).json({ error: 'VERIFY_FAILED', message: result.message });
      return;
    }
    res.json(result);
  });

  app.post('/api/auth/login', (req, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.email !== 'string' || typeof body?.password !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Email and password are required.' });
      return;
    }
    const result = authStore.loginWithPassword({
      email: body.email,
      password: body.password,
      ipAddress: getClientIp(req),
      userAgent: (req.headers['user-agent'] || 'Unknown').slice(0, 180),
    });

    if (!result.challengeToken && result.status === 'mfa_required') {
      res.status(401).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/auth/sso-google', async (req, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.idToken !== 'string' || !body.idToken) {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Firebase ID token is required.' });
      return;
    }
    try {
      const decoded = await verifyFirebaseIdToken(body.idToken);
      if (!decoded.email) {
        res.status(400).json({ error: 'MISSING_EMAIL', message: 'Google account has no email claim.' });
        return;
      }
      const result = authStore.loginWithGoogleSso({
        firebaseUid: decoded.uid,
        email: decoded.email,
        displayName: decoded.name || decoded.email.split('@')[0],
        emailVerified: Boolean(decoded.email_verified),
        ipAddress: getClientIp(req),
        userAgent: (req.headers['user-agent'] || 'Unknown').slice(0, 180),
      });
      res.json(result);
    } catch {
      res.status(401).json({ error: 'INVALID_ID_TOKEN', message: 'Failed to verify Firebase Google SSO token.' });
    }
  });

  app.post('/api/auth/mfa/totp/setup', async (req, res) => {
    const body = req.body as Record<string, unknown>;
    const token = getBearerToken(req);
    let userId: string | undefined;
    if (token) {
      const check = authStore.validateSession(token, { touchActivity: true });
      if (check.ok) userId = check.user.id;
    }
    const challengeToken = typeof body?.challengeToken === 'string' ? body.challengeToken : undefined;
    if (!userId && !challengeToken) {
      res.status(401).json({ error: 'UNAUTHORIZED', message: 'Session or active MFA challenge required.' });
      return;
    }
    const setup = authStore.beginTotpSetup({ userId, challengeToken });
    if (!setup) {
      res.status(400).json({ error: 'SETUP_FAILED', message: 'Could not initialize TOTP setup.' });
      return;
    }
    const qrDataUrl = await QRCode.toDataURL(setup.otpauthUri, { width: 196, margin: 1 });
    res.json({
      secret: setup.secret,
      otpauthUri: setup.otpauthUri,
      qrDataUrl,
    });
  });

  app.post('/api/auth/mfa/totp/activate', (req, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.code !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: '6-digit code is required.' });
      return;
    }
    const token = getBearerToken(req);
    let userId: string | undefined;
    if (token) {
      const check = authStore.validateSession(token, { touchActivity: true });
      if (check.ok) userId = check.user.id;
    }
    const challengeToken = typeof body?.challengeToken === 'string' ? body.challengeToken : undefined;
    if (!userId && !challengeToken) {
      res.status(401).json({ error: 'UNAUTHORIZED', message: 'Session or active MFA challenge required.' });
      return;
    }

    const result = authStore.activateTotpSetup({
      userId,
      challengeToken,
      code: body.code,
      ipAddress: getClientIp(req),
      userAgent: (req.headers['user-agent'] || 'Unknown').slice(0, 180),
    });

    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/auth/mfa/verify', (req, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.challengeToken !== 'string' || typeof body?.code !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Challenge token and 6-digit TOTP code are required.' });
      return;
    }
    const result = authStore.verifyTotpChallenge({
      challengeToken: body.challengeToken,
      code: body.code,
      ipAddress: getClientIp(req),
      userAgent: (req.headers['user-agent'] || 'Unknown').slice(0, 180),
    });
    if (result.status !== 'authenticated') {
      res.status(401).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/auth/mfa/demo-code', (req, res) => {
    const body = req.body as Record<string, unknown>;
    const token = getBearerToken(req);
    let userId: string | undefined;
    if (token) {
      const check = authStore.validateSession(token, { touchActivity: false });
      if (check.ok) userId = check.user.id;
    }
    const challengeToken = typeof body?.challengeToken === 'string' ? body.challengeToken : undefined;
    const preview = authStore.getDemoTotpPreview({ challengeToken, userId });
    if (!preview) {
      res.status(404).json({ error: 'UNAVAILABLE', message: 'Demo TOTP preview is only available for seeded demo accounts.' });
      return;
    }
    res.json(preview);
  });

  app.post('/api/auth/webauthn/register-options', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const opts = authStore.createWebAuthnOptions(req.zgAuth!.user.id);
    res.json(opts);
  });

  app.post('/api/auth/webauthn/register-verify', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    if (
      typeof body?.challengeId !== 'string' ||
      typeof body?.credentialId !== 'string' ||
      typeof body?.publicKeyB64 !== 'string'
    ) {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Missing WebAuthn registration fields.' });
      return;
    }
    const result = authStore.verifyWebAuthnRegistration({
      userId: req.zgAuth!.user.id,
      challengeId: body.challengeId,
      credentialId: body.credentialId,
      publicKeyB64: body.publicKeyB64,
      label: typeof body.label === 'string' ? body.label : 'Passkey',
      simulated: Boolean(body.simulated),
      ipAddress: getClientIp(req),
    });
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/auth/webauthn/auth-options', (_req, res) => {
    const opts = authStore.createWebAuthnOptions();
    res.json(opts);
  });

  app.post('/api/auth/webauthn/auth-verify', (req, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.challengeId !== 'string' || typeof body?.credentialId !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'WebAuthn challengeId and credentialId are required.' });
      return;
    }
    const result = authStore.verifyWebAuthnLogin({
      challengeId: body.challengeId,
      credentialId: body.credentialId,
      email: typeof body.email === 'string' ? body.email : undefined,
      challengeToken: typeof body.challengeToken === 'string' ? body.challengeToken : undefined,
      simulated: Boolean(body.simulated),
      ipAddress: getClientIp(req),
      userAgent: (req.headers['user-agent'] || 'Unknown').slice(0, 180),
    });
    if (result.status !== 'authenticated') {
      res.status(401).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/auth/cert/issue', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const cert = authStore.issueSimulatedCertForUser(req.zgAuth!.user.id, getClientIp(req));
    if (!cert) {
      res.status(404).json({ error: 'USER_NOT_FOUND', message: 'User not found.' });
      return;
    }
    res.status(201).json({ cert, user: authStore.toPublicUser(req.zgAuth!.user) });
  });

  app.post('/api/auth/cert/revoke', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.serialNumber !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Certificate serialNumber required.' });
      return;
    }
    const ok = authStore.revokeSimulatedCert(req.zgAuth!.user.id, body.serialNumber, getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'CERT_NOT_FOUND', message: 'Certificate not found.' });
      return;
    }
    res.json({ ok: true, user: authStore.toPublicUser(req.zgAuth!.user) });
  });

  app.post('/api/auth/cert/authenticate', (req, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.email !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Email is required for simulated client cert auth.' });
      return;
    }
    const result = authStore.authenticateWithSimulatedCert({
      email: body.email,
      serialNumber: typeof body.serialNumber === 'string' ? body.serialNumber : undefined,
      challengeToken: typeof body.challengeToken === 'string' ? body.challengeToken : undefined,
      ipAddress: getClientIp(req),
      userAgent: (req.headers['user-agent'] || 'Unknown').slice(0, 180),
    });
    if (result.status !== 'authenticated') {
      res.status(401).json(result);
      return;
    }
    res.json(result);
  });

  app.get('/api/sessions/me', (req: AuthedRequest, res, next) => {
    const peek = req.query.peek === '1';
    return requireZeroGateSession(!peek)(req, res, next);
  }, (req: AuthedRequest, res) => {
    const { session, user } = req.zgAuth!;
    res.json({
      user: authStore.toPublicUser(user),
      currentSession: session,
      sessions: authStore.getUserSessions(user.id),
      devices: authStore.getUserDevices(user.id),
      policies: authStore.getPolicies(),
      lastEvaluation: authStore.getLastEvaluation(session.id),
      auditLogs: authStore.getAuditLogsForUser(user.id, user.role === 'admin', 60),
      auditChain: authStore.verifyAuditChain(),
      persistence: authStore.getPersistenceStatus(),
      liveEvents: authStore.getRecentLiveEvents(user.id, user.role === 'admin', 35),
    });
  });

  app.get('/api/events/stream', requireZeroGateSession(false), (req: AuthedRequest, res) => {
    const { user, session } = req.zgAuth!;
    const isAdmin = user.role === 'admin';

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const writeEvent = (payload: unknown) => {
      res.write(`data: ${JSON.stringify(payload)}\n\n`);
    };

    writeEvent({
      id: `conn_${Date.now()}`,
      type: 'connected',
      timestamp: Date.now(),
      userId: user.id,
      sessionId: session.id,
      severity: 'low',
      outcome: 'allow',
      title: 'Live Telemetry Stream Connected',
      detail: `Continuous Zero Trust verification stream active for ${user.email}.`,
    });

    const unsubscribe = authStore.subscribeEvents((evt) => {
      const relevant =
        isAdmin ||
        !evt.userId ||
        evt.userId === user.id ||
        evt.userId === 'system' ||
        evt.sessionId === session.id;
      if (relevant) {
        writeEvent(evt);
      }
    });

    const heartbeat = setInterval(() => {
      res.write(': keepalive\n\n');
    }, 20_000);

    req.on('close', () => {
      clearInterval(heartbeat);
      unsubscribe();
      res.end();
    });
  });

  app.post('/api/sessions/revoke', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const { session, user } = req.zgAuth!;
    if (body?.allOthers === true) {
      const revokedCount = authStore.revokeOtherSessions(user.id, session.id, getClientIp(req));
      res.json({ ok: true, revokedCount, sessions: authStore.getUserSessions(user.id) });
      return;
    }
    if (typeof body?.sessionId !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'sessionId or allOthers required.' });
      return;
    }
    const targetSessions = authStore.getUserSessions(user.id);
    const ownsTarget = targetSessions.some((s) => s.id === body.sessionId);
    if (!ownsTarget && user.role !== 'admin') {
      res.status(403).json({ error: 'FORBIDDEN', message: 'Cannot revoke another user session.' });
      return;
    }
    const ok = authStore.revokeSession(body.sessionId, user.id, 'Revoked via Session Manager.', getClientIp(req));
    if (!ok) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Session not found.' });
      return;
    }
    res.json({ ok: true, sessions: authStore.getUserSessions(user.id) });
  });

  app.post('/api/sessions/simulate-idle-timeout', requireZeroGateSession(false), (req: AuthedRequest, res) => {
    const ok = authStore.simulateIdleTimeout(req.zgAuth!.session.id);
    res.json({ ok, message: 'Session idle timestamp aged past timeout; next verification request will reject.' });
  });

  app.post('/api/sessions/logout', requireZeroGateSession(false), (req: AuthedRequest, res) => {
    authStore.revokeSession(req.zgAuth!.session.id, req.zgAuth!.user.id, 'User signed out.', getClientIp(req));
    res.json({ ok: true });
  });

  app.get('/api/admin/users', requireZeroGateSession(true), requireAdminRole, (_req, res) => {
    res.json({ users: authStore.getAllUsersForAdmin() });
  });

  app.post('/api/admin/users/:id/decision', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const approvalStatus = body?.approvalStatus as ApprovalStatus | undefined;
    const role = body?.role as UserRole | undefined;
    if (
      approvalStatus && !['pending', 'approved', 'rejected'].includes(approvalStatus) ||
      role && !['admin', 'employee', 'contractor'].includes(role)
    ) {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Invalid approvalStatus or role.' });
      return;
    }
    const updated = authStore.adminUpdateUser(
      String(req.params.id),
      req.zgAuth!.user,
      { approvalStatus, role },
      getClientIp(req),
    );
    if (!updated) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'User not found.' });
      return;
    }
    res.json({ user: updated });
  });

  app.get('/api/admin/audit', requireZeroGateSession(true), requireAdminRole, (_req, res) => {
    res.json({
      logs: authStore.getAuditLogsForUser('', true, 100),
      integrity: authStore.verifyAuditChain(),
    });
  });

  // Phase 2: Devices, Endpoint Security Agent Posture, Policy Engine & PEP
  app.get('/api/devices', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const { user } = req.zgAuth!;
    res.json({
      devices: user.role === 'admin' ? authStore.getAllDevicesForAdmin() : authStore.getUserDevices(user.id),
      myDevices: authStore.getUserDevices(user.id),
    });
  });

  app.post('/api/devices/register', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const rawPosture = (body?.posture || {}) as Record<string, unknown>;
    if (typeof body?.name !== 'string' || typeof body?.fingerprint !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Device name and fingerprint are required.' });
      return;
    }
    const patchLevel: PatchLevel =
      rawPosture.patchLevel === 'behind_30d' || rawPosture.patchLevel === 'critical_outdated'
        ? rawPosture.patchLevel
        : 'current';

    const posture: DevicePosture = {
      os: typeof rawPosture.os === 'string' ? rawPosture.os.slice(0, 40) : 'Unknown OS',
      osVersion: typeof rawPosture.osVersion === 'string' ? rawPosture.osVersion.slice(0, 40) : '1.0',
      browser: typeof rawPosture.browser === 'string' ? rawPosture.browser.slice(0, 40) : 'Chrome',
      browserVersion: typeof rawPosture.browserVersion === 'string' ? rawPosture.browserVersion.slice(0, 40) : '132',
      diskEncrypted: Boolean(rawPosture.diskEncrypted),
      antivirusActive: Boolean(rawPosture.antivirusActive),
      antivirusUpdated: Boolean(rawPosture.antivirusUpdated),
      patchLevel,
      firewallEnabled: Boolean(rawPosture.firewallEnabled),
      screenLockEnabled: Boolean(rawPosture.screenLockEnabled),
      managedDevice: Boolean(rawPosture.managedDevice),
    };

    const device = authStore.registerDevice({
      userId: req.zgAuth!.user.id,
      userEmail: req.zgAuth!.user.email,
      name: body.name,
      fingerprint: body.fingerprint,
      posture,
      ipAddress: getClientIp(req),
    });

    res.status(201).json({ device });
  });

  app.post('/api/devices/:id/posture', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const patch: Partial<DevicePosture> = {};

    if (typeof body.os === 'string') patch.os = body.os.slice(0, 40);
    if (typeof body.osVersion === 'string') patch.osVersion = body.osVersion.slice(0, 40);
    if (typeof body.browser === 'string') patch.browser = body.browser.slice(0, 40);
    if (typeof body.browserVersion === 'string') patch.browserVersion = body.browserVersion.slice(0, 40);
    if (typeof body.diskEncrypted === 'boolean') patch.diskEncrypted = body.diskEncrypted;
    if (typeof body.antivirusActive === 'boolean') patch.antivirusActive = body.antivirusActive;
    if (typeof body.antivirusUpdated === 'boolean') patch.antivirusUpdated = body.antivirusUpdated;
    if (body.patchLevel === 'current' || body.patchLevel === 'behind_30d' || body.patchLevel === 'critical_outdated') {
      patch.patchLevel = body.patchLevel;
    }
    if (typeof body.firewallEnabled === 'boolean') patch.firewallEnabled = body.firewallEnabled;
    if (typeof body.screenLockEnabled === 'boolean') patch.screenLockEnabled = body.screenLockEnabled;
    if (typeof body.managedDevice === 'boolean') patch.managedDevice = body.managedDevice;

    const updated = authStore.updateDevicePosture({
      deviceId: String(req.params.id),
      actorUser: req.zgAuth!.user,
      posturePatch: patch,
      ipAddress: getClientIp(req),
    });

    if (!updated) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Device not found or access denied.' });
      return;
    }
    res.json({ device: updated });
  });

  app.get('/api/policies', requireZeroGateSession(true), (_req, res) => {
    res.json({ policies: authStore.getPolicies() });
  });

  app.put('/api/policies/:id', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const patch: Record<string, unknown> = {};

    if (Array.isArray(body.allowedRoles)) {
      patch.allowedRoles = body.allowedRoles.filter((r) => r === 'admin' || r === 'employee' || r === 'contractor');
    }
    if (typeof body.requireManagedDevice === 'boolean') patch.requireManagedDevice = body.requireManagedDevice;
    if (typeof body.minPostureScore === 'number') patch.minPostureScore = Math.max(0, Math.min(100, Math.round(body.minPostureScore)));
    if (typeof body.requireDiskEncryption === 'boolean') patch.requireDiskEncryption = body.requireDiskEncryption;
    if (typeof body.requireAntivirus === 'boolean') patch.requireAntivirus = body.requireAntivirus;
    if (Array.isArray(body.allowedCountries)) {
      patch.allowedCountries = body.allowedCountries.filter((c): c is string => typeof c === 'string' && c.length <= 4).slice(0, 20);
    }
    if (typeof body.businessHoursOnly === 'boolean') patch.businessHoursOnly = body.businessHoursOnly;
    if (typeof body.stepUpRiskThreshold === 'number') patch.stepUpRiskThreshold = Math.max(5, Math.min(95, Math.round(body.stepUpRiskThreshold)));
    if (typeof body.denyRiskThreshold === 'number') patch.denyRiskThreshold = Math.max(10, Math.min(100, Math.round(body.denyRiskThreshold)));
    if (typeof body.enabled === 'boolean') patch.enabled = body.enabled;

    const updated = authStore.updatePolicy(String(req.params.id), req.zgAuth!.user, patch, getClientIp(req));
    if (!updated) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Policy not found.' });
      return;
    }
    res.json({ policy: updated });
  });

  app.post('/api/pep/evaluate', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const rawCtx = (body?.context || {}) as Record<string, unknown>;
    const scope: PolicyScope =
      body.scope === 'hr' || body.scope === 'finance' || body.scope === 'devops' ? body.scope : 'global';

    const context: AccessContext = {
      ipAddress: typeof rawCtx.ipAddress === 'string' ? rawCtx.ipAddress.slice(0, 64) : getClientIp(req),
      country: typeof rawCtx.country === 'string' ? rawCtx.country.slice(0, 4).toUpperCase() : 'US',
      city: typeof rawCtx.city === 'string' ? rawCtx.city.slice(0, 64) : 'San Francisco',
      hourUtc:
        typeof rawCtx.hourUtc === 'number' && Number.isFinite(rawCtx.hourUtc)
          ? Math.max(0, Math.min(23, Math.floor(rawCtx.hourUtc)))
          : new Date().getUTCHours(),
      isNewLocation: Boolean(rawCtx.isNewLocation),
      isTorOrVpn: Boolean(rawCtx.isTorOrVpn),
    };

    const result = authStore.evaluatePolicyEnforcementPoint({
      session: req.zgAuth!.session,
      user: req.zgAuth!.user,
      deviceId: typeof body.deviceId === 'string' ? body.deviceId : undefined,
      scope,
      context,
      autoRevokeOnDeny: body.autoRevokeOnDeny !== false,
    });

    res.json({
      evaluation: result,
      currentSession: req.zgAuth!.session,
    });
  });

  app.post('/api/sessions/step-up', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.code !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: '6-digit TOTP code required for step-up.' });
      return;
    }
    const result = authStore.fulfillSessionStepUpMfa({
      session: req.zgAuth!.session,
      user: req.zgAuth!.user,
      code: body.code,
      ipAddress: getClientIp(req),
    });
    if (!result.ok) {
      res.status(401).json(result);
      return;
    }
    res.json({ ok: true, message: result.message, currentSession: req.zgAuth!.session });
  });

  // Phase 3: App Access Portal, SDP, Access Request Workflow, Simulated Tunnel & ZTNA Proxy
  function parseAccessContext(req: express.Request, rawCtx: Record<string, unknown>): AccessContext {
    return {
      ipAddress: typeof rawCtx.ipAddress === 'string' ? rawCtx.ipAddress.slice(0, 64) : getClientIp(req),
      country: typeof rawCtx.country === 'string' ? rawCtx.country.slice(0, 4).toUpperCase() : 'US',
      city: typeof rawCtx.city === 'string' ? rawCtx.city.slice(0, 64) : 'San Francisco',
      hourUtc:
        typeof rawCtx.hourUtc === 'number' && Number.isFinite(rawCtx.hourUtc)
          ? Math.max(0, Math.min(23, Math.floor(rawCtx.hourUtc)))
          : 14,
      isNewLocation: Boolean(rawCtx.isNewLocation),
      isTorOrVpn: Boolean(rawCtx.isTorOrVpn),
    };
  }

  function parseAppId(raw: unknown): InternalAppId | null {
    if (raw === 'hr' || raw === 'finance' || raw === 'devops') return raw;
    return null;
  }

  app.get('/api/portal/state', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const { user, session } = req.zgAuth!;
    res.json(authStore.getPortalState(user, session));
  });

  app.post('/api/portal/tunnel', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.connected !== 'boolean') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Boolean connected field is required.' });
      return;
    }
    const tunnel = authStore.setTunnelConnected(
      req.zgAuth!.session.id,
      req.zgAuth!.user,
      body.connected,
      getClientIp(req),
    );
    res.json({ tunnel });
  });

  app.post('/api/portal/requests', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const appId = parseAppId(body?.appId);
    if (!appId || typeof body?.justification !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Valid appId and justification are required.' });
      return;
    }
    const durationHours =
      typeof body.durationHours === 'number' && Number.isFinite(body.durationHours) ? body.durationHours : 24;
    const result = authStore.submitAppAccessRequest({
      user: req.zgAuth!.user,
      appId,
      justification: body.justification,
      durationHours,
      ipAddress: getClientIp(req),
    });
    if (!result.ok) {
      res.status(400).json({ error: 'REQUEST_REJECTED', message: result.message });
      return;
    }
    res.status(201).json(result);
  });

  app.post('/api/portal/requests/:id/decide', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    if (body?.decision !== 'approved' && body?.decision !== 'rejected') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'decision must be approved or rejected.' });
      return;
    }
    const result = authStore.decideAppAccessRequest({
      requestId: String(req.params.id),
      adminUser: req.zgAuth!.user,
      decision: body.decision,
      note: typeof body.note === 'string' ? body.note : undefined,
      ipAddress: getClientIp(req),
    });
    if (!result.ok) {
      res.status(404).json({ error: 'NOT_FOUND', message: result.message });
      return;
    }
    res.json(result);
  });

  app.post('/api/proxy/:appId/access', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const appId = parseAppId(req.params.appId);
    if (!appId) {
      res.status(404).json({ error: 'APP_NOT_FOUND', message: 'Unknown internal application.' });
      return;
    }
    const body = req.body as Record<string, unknown>;
    const context = parseAccessContext(req, (body?.context || {}) as Record<string, unknown>);
    const outcome = authStore.proxyAppRequest({
      session: req.zgAuth!.session,
      user: req.zgAuth!.user,
      appId,
      deviceId: typeof body?.deviceId === 'string' ? body.deviceId : undefined,
      context,
    });
    if (!outcome.ok) {
      const failed = outcome as Extract<typeof outcome, { ok: false }>;
      res.status(failed.statusCode).json({
        error: failed.code,
        message: failed.message,
        evaluation: failed.evaluation,
        currentSession: req.zgAuth!.session,
      });
      return;
    }
    res.json(outcome.data);
  });

  app.post('/api/proxy/:appId/action', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const appId = parseAppId(req.params.appId);
    if (!appId) {
      res.status(404).json({ error: 'APP_NOT_FOUND', message: 'Unknown internal application.' });
      return;
    }
    const body = req.body as Record<string, unknown>;
    if (typeof body?.actionType !== 'string') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'actionType is required.' });
      return;
    }
    const context = parseAccessContext(req, (body?.context || {}) as Record<string, unknown>);
    const outcome = authStore.proxyAppRequest({
      session: req.zgAuth!.session,
      user: req.zgAuth!.user,
      appId,
      deviceId: typeof body?.deviceId === 'string' ? body.deviceId : undefined,
      context,
      action: {
        actionType: body.actionType.slice(0, 40),
        targetId: typeof body.targetId === 'string' ? body.targetId.slice(0, 40) : undefined,
      },
    });
    if (!outcome.ok) {
      const failed = outcome as Extract<typeof outcome, { ok: false }>;
      res.status(failed.statusCode).json({
        error: failed.code,
        message: failed.message,
        evaluation: failed.evaluation,
        currentSession: req.zgAuth!.session,
      });
      return;
    }
    res.json(outcome.data);
  });

  // Phase 4: Security Operations, Threat Detection, DLP, DNS/Firewall (SIMULATED), SIEM & Attack Simulator
  app.get('/api/secops/overview', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    res.json(authStore.getSecOpsOverview(req.zgAuth!.user));
  });

  app.get('/api/analytics/overview', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const rawRange = req.query.range;
    const range = rawRange === '24h' || rawRange === '30d' ? rawRange : '7d';
    res.json(authStore.getAnalyticsOverview(req.zgAuth!.user, range));
  });

  app.post('/api/secops/notifications/read', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const notificationId = typeof body?.notificationId === 'string' ? body.notificationId : undefined;
    authStore.markNotificationRead(req.zgAuth!.user.id, notificationId);
    res.json({ ok: true });
  });

  app.post('/api/secops/alerts/:id/status', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    if (body?.status !== 'acknowledged' && body?.status !== 'resolved') {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Alert status must be acknowledged or resolved.' });
      return;
    }
    const updated = authStore.updateThreatAlertStatus({
      alertId: String(req.params.id),
      adminUser: req.zgAuth!.user,
      status: body.status,
      ipAddress: getClientIp(req),
    });
    if (!updated) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Alert not found.' });
      return;
    }
    res.json({ alert: updated });
  });

  app.post('/api/secops/dlp/inspect', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.payload !== 'string' || !body.payload.trim()) {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Payload text is required for DLP inspection.' });
      return;
    }
    const result = authStore.inspectTrafficPayload({
      user: req.zgAuth!.user,
      payload: body.payload,
      source: typeof body.source === 'string' ? body.source.slice(0, 60) : 'Manual Traffic Inspector',
      ipAddress: getClientIp(req),
    });
    res.json({ result });
  });

  app.post('/api/secops/dns/test', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    if (typeof body?.domain !== 'string' || !body.domain.trim()) {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Domain name is required.' });
      return;
    }
    const result = authStore.testSimulatedDnsLookup({
      actorUser: req.zgAuth!.user,
      domain: body.domain,
      ipAddress: getClientIp(req),
    });
    res.json(result);
  });

  app.post('/api/secops/dns/rules', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const validCategories: DnsBlockRule['category'][] = ['c2', 'phishing', 'exfiltration', 'anonymizer'];
    const category = validCategories.includes(body?.category as DnsBlockRule['category'])
      ? (body.category as DnsBlockRule['category'])
      : 'c2';

    const rule = authStore.addOrToggleDnsRule({
      adminUser: req.zgAuth!.user,
      ruleId: typeof body?.ruleId === 'string' ? body.ruleId : undefined,
      domain: typeof body?.domain === 'string' ? body.domain : undefined,
      category,
      ipAddress: getClientIp(req),
    });
    if (!rule) {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Provide a valid domain name or ruleId.' });
      return;
    }
    res.json({ rule });
  });

  app.post('/api/secops/firewall/test', requireZeroGateSession(true), (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const context = parseAccessContext(req, (body?.context || {}) as Record<string, unknown>);
    const result = authStore.testSimulatedFirewallPacket({
      actorUser: req.zgAuth!.user,
      context,
    });
    res.json(result);
  });

  app.post('/api/secops/firewall/rules/:id/toggle', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const rule = authStore.toggleFirewallRule(String(req.params.id), req.zgAuth!.user, getClientIp(req));
    if (!rule) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Firewall rule not found.' });
      return;
    }
    res.json({ rule });
  });

  app.get('/api/secops/siem/export', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const bundle = authStore.buildSiemExportBundle();
    if (req.query.download === '1') {
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', 'attachment; filename="zerogate-siem-export.json"');
    }
    res.json(bundle);
  });

  app.post('/api/secops/siem/webhook', requireZeroGateSession(true), requireAdminRole, async (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const simulatedReceiver = Boolean(body?.simulatedReceiver);
    const targetUrl = typeof body?.targetUrl === 'string' ? body.targetUrl : '';
    const delivery = await authStore.dispatchSiemWebhook({
      targetUrl,
      simulatedReceiver,
      adminUser: req.zgAuth!.user,
      ipAddress: getClientIp(req),
    });
    res.status(delivery.status === 'failed' ? 400 : 200).json({ delivery });
  });

  app.get('/api/secops/attack-simulator/target', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const targetEmail = typeof req.query.targetEmail === 'string' ? req.query.targetEmail : undefined;
    res.json({
      targets: authStore.getAttackSimulatorTargetOptions(),
      snapshot: authStore.getAttackSimulatorTargetState(targetEmail),
    });
  });

  app.post('/api/secops/attack-simulator/reset', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const targetEmail = typeof body?.targetEmail === 'string' ? body.targetEmail : undefined;
    const snapshot = authStore.resetAttackSimulatorTarget({
      targetEmail,
      adminUser: req.zgAuth!.user,
      ipAddress: getClientIp(req),
    });
    res.json({
      snapshot,
      message: `Restored healthy Zero Trust baseline for ${snapshot.user.displayName} (${snapshot.user.email}).`,
    });
  });

  app.post('/api/secops/attack-simulator', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const validScenarios: AttackScenarioType[] = [
      'risky_device',
      'impossible_travel',
      'brute_force',
      'brute_force_attempt',
      'dlp_exfiltration',
      'full_chain',
    ];
    if (!validScenarios.includes(body?.scenario as AttackScenarioType)) {
      res.status(400).json({ error: 'INVALID_INPUT', message: 'Invalid attack simulation scenario.' });
      return;
    }

    let devicePatch: Partial<DevicePosture> | undefined;
    if (body?.devicePatch && typeof body.devicePatch === 'object') {
      const rawPatch = body.devicePatch as Record<string, unknown>;
      devicePatch = {};
      if (typeof rawPatch.diskEncrypted === 'boolean') devicePatch.diskEncrypted = rawPatch.diskEncrypted;
      if (typeof rawPatch.antivirusActive === 'boolean') devicePatch.antivirusActive = rawPatch.antivirusActive;
      if (typeof rawPatch.antivirusUpdated === 'boolean') devicePatch.antivirusUpdated = rawPatch.antivirusUpdated;
      if (
        rawPatch.patchLevel === 'current' ||
        rawPatch.patchLevel === 'behind_30d' ||
        rawPatch.patchLevel === 'critical_outdated'
      ) {
        devicePatch.patchLevel = rawPatch.patchLevel;
      }
      if (typeof rawPatch.managedDevice === 'boolean') devicePatch.managedDevice = rawPatch.managedDevice;
      if (typeof rawPatch.firewallEnabled === 'boolean') devicePatch.firewallEnabled = rawPatch.firewallEnabled;
    }

    let travelConfig:
      | {
          fromCountry?: string;
          toCountry?: string;
          city?: string;
          ipAddress?: string;
          isTorOrVpn?: boolean;
          hourUtc?: number;
        }
      | undefined;
    if (body?.travelConfig && typeof body.travelConfig === 'object') {
      const rawTravel = body.travelConfig as Record<string, unknown>;
      travelConfig = {
        fromCountry: typeof rawTravel.fromCountry === 'string' ? rawTravel.fromCountry.slice(0, 4).toUpperCase() : undefined,
        toCountry: typeof rawTravel.toCountry === 'string' ? rawTravel.toCountry.slice(0, 4).toUpperCase() : undefined,
        city: typeof rawTravel.city === 'string' ? rawTravel.city.slice(0, 64) : undefined,
        ipAddress: typeof rawTravel.ipAddress === 'string' ? rawTravel.ipAddress.slice(0, 64) : undefined,
        isTorOrVpn: typeof rawTravel.isTorOrVpn === 'boolean' ? rawTravel.isTorOrVpn : undefined,
        hourUtc:
          typeof rawTravel.hourUtc === 'number' && Number.isFinite(rawTravel.hourUtc)
            ? Math.max(0, Math.min(23, Math.floor(rawTravel.hourUtc)))
            : undefined,
      };
    }

    const result = authStore.runAttackSimulation({
      scenario: body.scenario as AttackScenarioType,
      targetEmail: typeof body.targetEmail === 'string' ? body.targetEmail : undefined,
      devicePatch,
      travelConfig,
      adminUser: req.zgAuth!.user,
      ipAddress: getClientIp(req),
    });
    res.json({ simulation: result });
  });

  // Phase 5: Admin Baseline Reset & Gemini AI SecOps Analyst / Policy Copilot
  app.post('/api/admin/baseline-reset', requireZeroGateSession(true), requireAdminRole, (req: AuthedRequest, res) => {
    const persistence = authStore.resetAllToBaseline(
      req.zgAuth!.user,
      req.zgAuth!.session.id,
      getClientIp(req),
    );
    res.json({
      ok: true,
      persistence,
      message: 'ZeroGate persisted state restored to clean demo baseline.',
    });
  });

  app.post('/api/secops/ai/triage', requireZeroGateSession(true), requireAdminRole, async (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const alertId = typeof body?.alertId === 'string' && body.alertId.trim() ? body.alertId.trim() : undefined;
    try {
      const contextSnapshot = authStore.getAiTriageContext(alertId);
      const brief = await generateSecOpsTriageBrief({ alertId, contextSnapshot });
      authStore.recordAudit(
        req.zgAuth!.user.id,
        req.zgAuth!.user.email,
        'AI_SECOPS_TRIAGE_GENERATED',
        'allow',
        `Generated Gemini AI triage brief (${brief.severityAssessment.toUpperCase()})${alertId ? ` for alert ${alertId}` : ''}.`,
        getClientIp(req),
      );
      res.json({ brief });
    } catch (err) {
      if (err instanceof GeminiUnavailableError) {
        res.status(err.statusCode).json({ error: 'AI_UNAVAILABLE', message: err.message });
        return;
      }
      res.status(500).json({
        error: 'AI_TRIAGE_ERROR',
        message: err instanceof Error ? err.message : 'Unexpected error generating AI triage brief.',
      });
    }
  });

  app.post('/api/secops/ai/policy-draft', requireZeroGateSession(true), requireAdminRole, async (req: AuthedRequest, res) => {
    const body = req.body as Record<string, unknown>;
    const prompt = typeof body?.prompt === 'string' ? body.prompt.trim() : '';
    if (prompt.length < 6 || prompt.length > 600) {
      res.status(400).json({
        error: 'INVALID_INPUT',
        message: 'Provide a policy requirement between 6 and 600 characters.',
      });
      return;
    }
    const targetScopeHint: PolicyScope | undefined =
      body.targetScope === 'global' || body.targetScope === 'hr' || body.targetScope === 'finance' || body.targetScope === 'devops'
        ? body.targetScope
        : undefined;
    try {
      const draft = await generatePolicyDraftFromPrompt({
        prompt,
        targetScopeHint,
        existingPolicies: authStore.getPolicies(),
      });
      authStore.recordAudit(
        req.zgAuth!.user.id,
        req.zgAuth!.user.email,
        'AI_POLICY_DRAFT_GENERATED',
        'allow',
        `Generated AI Zero Trust policy draft targeting scope "${draft.targetScope}".`,
        getClientIp(req),
      );
      res.json({ draft });
    } catch (err) {
      if (err instanceof GeminiUnavailableError) {
        res.status(err.statusCode).json({ error: 'AI_UNAVAILABLE', message: err.message });
        return;
      }
      res.status(500).json({
        error: 'AI_POLICY_ERROR',
        message: err instanceof Error ? err.message : 'Unexpected error generating AI policy draft.',
      });
    }
  });

  return app;
}

async function startServer() {
  const app = createApp();
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ZeroGate server listening on http://localhost:${PORT}`);
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  startServer();
}
