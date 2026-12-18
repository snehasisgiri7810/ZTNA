import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AccessContext,
  AdminFleetSummary,
  AnalyticsOverviewResponse,
  AnalyticsTimeRange,
  AppAccessRequest,
  AppAccessStatItem,
  ApprovalStatus,
  AttackScenarioType,
  AttackSimulationResult,
  AttackSimulatorAppVerdict,
  AttackSimulatorTargetSnapshot,
  AttackTravelConfig,
  AuditEventRecord,
  AuthChallengeResponse,
  AuthMethod,
  DemoAccountInfo,
  DevOpsClusterRecord,
  DevOpsDeploymentRecord,
  DevicePosture,
  DlpInspectionResult,
  DnsBlockRule,
  FinanceAccountRecord,
  FinanceWireItem,
  FirewallRule,
  HrEmployeeRecord,
  HrPtoRequest,
  InternalAppDescriptor,
  InternalAppId,
  PersistenceStatus,
  PolicyEvaluationResult,
  PolicyScope,
  PolicyViolationCategoryItem,
  PolicyViolationSeriesPoint,
  ProxiedAppResponse,
  PublicUser,
  RecentViolationItem,
  RegisteredDevice,
  SecOpsOverviewResponse,
  SecureTunnelState,
  SiemWebhookDelivery,
  SimulatedClientCert,
  ThreatAlert,
  ThreatCategory,
  ThreatSeverity,
  TrustTrendPoint,
  UserRole,
  UserSecurityNotification,
  WebAuthnCredentialRecord,
  ZeroGateLiveEvent,
  ZeroGateSession,
  ZeroTrustPolicy,
} from '../shared/types';
import {
  computeAuditHash,
  computeTotp,
  generateTotpSecret,
  generateTotpUri,
  hashPassword,
  issueSimulatedClientCert,
  isSimulatedCertValid,
  signToken,
  verifyPassword,
  verifyToken,
  verifyTotpCode,
} from './crypto';
import { assessDevicePosture, evaluateZeroTrustPolicy } from './policyEngine';
import { detectImpossibleTravel, inspectTrafficForDlp, validateSiemWebhookUrl } from './secopsEngine';

export interface StoredUser {
  id: string;
  email: string;
  displayName: string;
  role: UserRole;
  department: string;
  passwordHash: string | null;
  emailVerified: boolean;
  emailVerificationToken: string | null;
  approvalStatus: ApprovalStatus;
  totpSecret: string | null;
  pendingTotpSecret: string | null;
  mfaEnrolled: boolean;
  isDemoAccount: boolean;
  authProvider: 'local' | 'google';
  webauthnCredentials: WebAuthnCredentialRecord[];
  clientCerts: SimulatedClientCert[];
  failedLoginAttempts: number;
  lockedUntil: number | null;
  createdAt: number;
}

const DEFAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000;
const DEFAULT_ABSOLUTE_TIMEOUT_MS = 8 * 60 * 60 * 1000;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 60 * 1000;

export const BOOTSTRAPPED_ADMIN_EMAIL = 'asisgiri25@gmail.com';

export class ZeroGateAuthStore {
  private readonly signingSecret: string;
  private usersById = new Map<string, StoredUser>();
  private userIdByEmail = new Map<string, string>();
  private sessionsById = new Map<string, ZeroGateSession>();
  private pendingChallenges = new Map<
    string,
    {
      id: string;
      userId: string;
      primaryMethod: AuthMethod;
      ipAddress: string;
      userAgent: string;
      expiresAt: number;
      consumed: boolean;
    }
  >();
  private webauthnChallenges = new Map<string, { challenge: string; userId?: string; expiresAt: number }>();
  private auditLogs: AuditEventRecord[] = [];
  private lastAuditHash = '0'.repeat(64);
  private demoPasswords: Record<string, string> = {};
  private devicesById = new Map<string, RegisteredDevice>();
  private policiesById = new Map<string, ZeroTrustPolicy>();
  private lastEvaluationBySession = new Map<string, PolicyEvaluationResult>();
  private appCatalog = new Map<InternalAppId, Omit<InternalAppDescriptor, 'grantExpiresAt'>>();
  private appGrantsByUser = new Map<string, Map<InternalAppId, number | null>>();
  private appRequestsById = new Map<string, AppAccessRequest>();
  private tunnelsBySessionId = new Map<string, SecureTunnelState>();
  private hrEmployees: HrEmployeeRecord[] = [];
  private hrPtoRequests: HrPtoRequest[] = [];
  private financeAccounts: FinanceAccountRecord[] = [];
  private financeWires: FinanceWireItem[] = [];
  private devopsClusters: DevOpsClusterRecord[] = [];
  private devopsDeployments: DevOpsDeploymentRecord[] = [];
  private threatAlerts: ThreatAlert[] = [];
  private dnsBlockRules: DnsBlockRule[] = [];
  private firewallRules: FirewallRule[] = [];
  private siemDeliveries: SiemWebhookDelivery[] = [];
  private userNotifications: UserSecurityNotification[] = [];
  private lastGeoByUserId = new Map<string, { country: string; seenAt: number }>();
  private lastSimulatedContextByUserId = new Map<string, AccessContext>();
  private dlpBlockedCount = 0;
  private readonly persistenceFilePath?: string;
  private persistTimer: ReturnType<typeof setTimeout> | null = null;
  private lastSavedAt: number | null = null;
  private suppressPersist = false;
  private eventListeners = new Set<(event: ZeroGateLiveEvent) => void>();
  private liveEvents: ZeroGateLiveEvent[] = [];
  private trustHistory: TrustTrendPoint[] = [];

  constructor(signingSecretOrOptions?: string | { signingSecret?: string; persistenceFilePath?: string }) {
    const opts =
      typeof signingSecretOrOptions === 'string'
        ? { signingSecret: signingSecretOrOptions }
        : signingSecretOrOptions || {};
    this.persistenceFilePath = opts.persistenceFilePath;
    const loaded = this.persistenceFilePath ? this.tryLoadSnapshot(this.persistenceFilePath) : null;
    this.signingSecret =
      opts.signingSecret ||
      process.env.ZEROGATE_SESSION_SECRET ||
      (typeof loaded?.signingSecret === 'string' ? loaded.signingSecret : undefined) ||
      crypto.randomBytes(32).toString('hex');

    if (loaded) {
      this.hydrateFromSnapshot(loaded);
    } else {
      this.seedBaselineState();
      this.persistNow();
    }
  }

  private seedBaselineState() {
    this.suppressPersist = true;
    try {
      this.seedDemoAccounts();
      this.seedDevicesAndPolicies();
      this.seedPortalAppsAndDemoData();
      this.seedSecOpsControls();
    } finally {
      this.suppressPersist = false;
    }
  }

  private seedDemoAccounts() {
    const seeds: Array<{
      id: string;
      email: string;
      displayName: string;
      role: UserRole;
      department: string;
      password: string;
      totpSecret: string;
    }> = [
      {
        id: 'demo_admin_01',
        email: 'admin@zerogate.io',
        displayName: 'Marcus Vance',
        role: 'admin',
        department: 'Security Operations',
        password: 'ZeroGate!Admin2026',
        totpSecret: 'JBSWY3DPEHPK3PXP',
      },
      {
        id: 'demo_emp_01',
        email: 'elena.employee@zerogate.io',
        displayName: 'Elena Rostova',
        role: 'employee',
        department: 'Platform Engineering',
        password: 'ZeroGate!Emp2026',
        totpSecret: 'KRSXG5CTMVRXEZLU',
      },
      {
        id: 'demo_cont_01',
        email: 'carlos.contractor@zerogate.io',
        displayName: 'Carlos Mendez',
        role: 'contractor',
        department: 'External Audit Partner',
        password: 'ZeroGate!Cont2026',
        totpSecret: 'MFRGGZDFMZTWQ2LK',
      },
    ];

    const now = Date.now();
    for (const seed of seeds) {
      this.demoPasswords[seed.email] = seed.password;
      const cert = issueSimulatedClientCert(seed.email, seed.role, now);
      const user: StoredUser = {
        id: seed.id,
        email: seed.email,
        displayName: seed.displayName,
        role: seed.role,
        department: seed.department,
        passwordHash: hashPassword(seed.password),
        emailVerified: true,
        emailVerificationToken: null,
        approvalStatus: 'approved',
        totpSecret: seed.totpSecret,
        pendingTotpSecret: null,
        mfaEnrolled: true,
        isDemoAccount: true,
        authProvider: 'local',
        webauthnCredentials: [],
        clientCerts: [cert],
        failedLoginAttempts: 0,
        lockedUntil: null,
        createdAt: now,
      };
      this.usersById.set(user.id, user);
      this.userIdByEmail.set(user.email, user.id);
    }

    this.recordAudit('system', 'system@zerogate.io', 'IDENTITY_SEED_INITIALIZED', 'allow', 'Seeded admin, employee, and contractor personas with TOTP and simulated mTLS certs.', '127.0.0.1');
  }

  public getDemoDirectory(): DemoAccountInfo[] {
    return Array.from(this.usersById.values())
      .filter((u) => u.isDemoAccount)
      .map((u) => ({
        email: u.email,
        displayName: u.displayName,
        role: u.role,
        department: u.department,
        passwordHint: this.demoPasswords[u.email] || '',
      }));
  }

  public toPublicUser(user: StoredUser): PublicUser {
    return {
      id: user.id,
      email: user.email,
      displayName: user.displayName,
      role: user.role,
      department: user.department,
      emailVerified: user.emailVerified,
      approvalStatus: user.approvalStatus,
      mfaEnrolled: user.mfaEnrolled,
      isDemoAccount: user.isDemoAccount,
      authProvider: user.authProvider,
      webauthnCredentials: user.webauthnCredentials.map((c) => ({
        id: c.id,
        label: c.label,
        createdAt: c.createdAt,
        simulated: c.simulated,
      })),
      clientCerts: user.clientCerts,
      failedLoginAttempts: user.failedLoginAttempts,
      lockedUntil: user.lockedUntil,
      createdAt: user.createdAt,
    };
  }

  public recordAudit(
    userId: string,
    userEmail: string,
    action: string,
    outcome: 'allow' | 'deny' | 'challenge',
    detail: string,
    ipAddress: string,
    nowMs = Date.now(),
  ): AuditEventRecord {
    const seq = this.auditLogs.length + 1;
    const prevHash = this.lastAuditHash;
    const hash = computeAuditHash(prevHash, {
      seq,
      timestamp: nowMs,
      userId,
      action,
      outcome,
      detail,
    });
    const record: AuditEventRecord = {
      id: `evt_${seq}_${crypto.randomBytes(4).toString('hex')}`,
      seq,
      timestamp: nowMs,
      userId,
      userEmail,
      action,
      outcome,
      detail,
      ipAddress,
      prevHash,
      hash,
    };
    this.lastAuditHash = hash;
    this.auditLogs.push(record);
    this.emitLiveEvent({
      type: 'audit',
      timestamp: nowMs,
      userId,
      severity: outcome === 'deny' ? 'high' : outcome === 'challenge' ? 'medium' : 'low',
      outcome,
      title: action.replace(/_/g, ' '),
      detail,
      action,
    });
    this.schedulePersist();
    return record;
  }

  public verifyAuditChain(): { valid: boolean; totalRecords: number; brokenAtSeq?: number } {
    let expectedPrev = '0'.repeat(64);
    for (const rec of this.auditLogs) {
      if (rec.prevHash !== expectedPrev) {
        return { valid: false, totalRecords: this.auditLogs.length, brokenAtSeq: rec.seq };
      }
      const recomputed = computeAuditHash(rec.prevHash, {
        seq: rec.seq,
        timestamp: rec.timestamp,
        userId: rec.userId,
        action: rec.action,
        outcome: rec.outcome,
        detail: rec.detail,
      });
      if (recomputed !== rec.hash) {
        return { valid: false, totalRecords: this.auditLogs.length, brokenAtSeq: rec.seq };
      }
      expectedPrev = rec.hash;
    }
    return { valid: true, totalRecords: this.auditLogs.length };
  }

  public registerUser(params: {
    email: string;
    displayName: string;
    password: string;
    department?: string;
    ipAddress: string;
  }): { ok: true; user: PublicUser; verificationToken: string } | { ok: false; error: string } {
    const email = params.email.trim().toLowerCase();
    const displayName = params.displayName.trim();
    const department = (params.department || 'External').trim();

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return { ok: false, error: 'Enter a valid work email address.' };
    }
    if (displayName.length < 2 || displayName.length > 80) {
      return { ok: false, error: 'Display name must be between 2 and 80 characters.' };
    }
    if (params.password.length < 10) {
      return { ok: false, error: 'Password must be at least 10 characters.' };
    }
    if (this.userIdByEmail.has(email)) {
      return { ok: false, error: 'An identity with this email already exists.' };
    }

    const id = `usr_${crypto.randomBytes(6).toString('hex')}`;
    const verificationToken = `zg_verify_${crypto.randomBytes(6).toString('hex')}`;
    const now = Date.now();
    const user: StoredUser = {
      id,
      email,
      displayName,
      role: 'contractor',
      department,
      passwordHash: hashPassword(params.password),
      emailVerified: false,
      emailVerificationToken: verificationToken,
      approvalStatus: 'pending',
      totpSecret: null,
      pendingTotpSecret: null,
      mfaEnrolled: false,
      isDemoAccount: false,
      authProvider: 'local',
      webauthnCredentials: [],
      clientCerts: [],
      failedLoginAttempts: 0,
      lockedUntil: null,
      createdAt: now,
    };

    this.usersById.set(user.id, user);
    this.userIdByEmail.set(email, user.id);
    this.recordAudit(
      user.id,
      user.email,
      'USER_REGISTERED',
      'challenge',
      'New user registered; awaiting simulated email verification and admin approval.',
      params.ipAddress,
      now,
    );

    return { ok: true, user: this.toPublicUser(user), verificationToken };
  }

  public verifySimulatedEmail(email: string, token: string, ipAddress: string): { ok: boolean; message: string; user?: PublicUser } {
    const normalized = email.trim().toLowerCase();
    const uid = this.userIdByEmail.get(normalized);
    if (!uid) return { ok: false, message: 'Identity not found.' };
    const user = this.usersById.get(uid)!;

    if (user.emailVerified) {
      return { ok: true, message: 'Email is already verified.', user: this.toPublicUser(user) };
    }
    if (!user.emailVerificationToken || user.emailVerificationToken !== token.trim()) {
      this.recordAudit(user.id, user.email, 'EMAIL_VERIFY_FAILED', 'deny', 'Invalid simulated email verification token.', ipAddress);
      return { ok: false, message: 'Invalid verification token.' };
    }

    user.emailVerified = true;
    user.emailVerificationToken = null;
    this.recordAudit(user.id, user.email, 'EMAIL_VERIFIED_SIMULATED', 'allow', 'Email ownership verified via simulated verification token.', ipAddress);
    return {
      ok: true,
      message:
        user.approvalStatus === 'approved'
          ? 'Email verified. You may now sign in.'
          : 'Email verified. Waiting for Admin approval before Zero Trust session issuance.',
      user: this.toPublicUser(user),
    };
  }

  public loginWithPassword(params: {
    email: string;
    password: string;
    ipAddress: string;
    userAgent: string;
    nowMs?: number;
  }): AuthChallengeResponse {
    const now = params.nowMs ?? Date.now();
    const email = params.email.trim().toLowerCase();
    const uid = this.userIdByEmail.get(email);

    if (!uid) {
      this.recordAudit('unknown', email || 'unknown', 'LOGIN_FAILED', 'deny', 'Unknown account email.', params.ipAddress, now);
      return { status: 'mfa_required', message: 'Invalid credentials.' };
    }

    const user = this.usersById.get(uid)!;

    if (user.lockedUntil && now < user.lockedUntil) {
      const waitSec = Math.ceil((user.lockedUntil - now) / 1000);
      this.recordAudit(user.id, user.email, 'LOGIN_BLOCKED_LOCKOUT', 'deny', `Brute-force lockout active (${waitSec}s remaining).`, params.ipAddress, now);
      return {
        status: 'mfa_required',
        message: `Account temporarily locked after repeated failures. Retry in ${waitSec}s.`,
      };
    }

    if (!user.passwordHash || !verifyPassword(params.password, user.passwordHash)) {
      user.failedLoginAttempts += 1;
      if (user.failedLoginAttempts >= MAX_FAILED_ATTEMPTS) {
        user.lockedUntil = now + LOCKOUT_MS;
        this.recordAudit(
          user.id,
          user.email,
          'BRUTE_FORCE_LOCKOUT',
          'deny',
          `Account locked for 60s after ${user.failedLoginAttempts} consecutive failed password attempts.`,
          params.ipAddress,
          now,
        );
        this.raiseThreatAlert({
          category: 'brute_force',
          severity: 'critical',
          title: 'Brute-Force Credential Lockout Triggered',
          detail: `${user.email} locked for 60s after ${user.failedLoginAttempts} failed password attempts from ${params.ipAddress}.`,
          userId: user.id,
          userEmail: user.email,
          ipAddress: params.ipAddress,
          riskScore: 90,
          nowMs: now,
        });
      } else {
        this.recordAudit(
          user.id,
          user.email,
          'LOGIN_FAILED',
          'deny',
          `Incorrect password (attempt ${user.failedLoginAttempts}/${MAX_FAILED_ATTEMPTS}).`,
          params.ipAddress,
          now,
        );
        if (user.failedLoginAttempts >= 3) {
          this.raiseThreatAlert({
            category: 'brute_force',
            severity: 'medium',
            title: 'Repeated Failed Authentication Attempts',
            detail: `${user.failedLoginAttempts} consecutive invalid password attempts on ${user.email} from ${params.ipAddress}.`,
            userId: user.id,
            userEmail: user.email,
            ipAddress: params.ipAddress,
            riskScore: 45,
            nowMs: now,
          });
        }
      }
      return { status: 'mfa_required', message: 'Invalid email or password.' };
    }

    user.failedLoginAttempts = 0;
    user.lockedUntil = null;

    if (!user.emailVerified) {
      this.recordAudit(user.id, user.email, 'LOGIN_GATE_EMAIL_UNVERIFIED', 'deny', 'Sign-in blocked: email not verified.', params.ipAddress, now);
      return {
        status: 'email_verification_required',
        verificationTokenPreview: user.emailVerificationToken || undefined,
        message: 'Verify your email address before proceeding.',
        user: this.toPublicUser(user),
      };
    }

    if (user.approvalStatus !== 'approved') {
      this.recordAudit(user.id, user.email, 'LOGIN_GATE_ADMIN_APPROVAL', 'deny', `Sign-in blocked: account approval status is ${user.approvalStatus}.`, params.ipAddress, now);
      return {
        status: 'admin_approval_pending',
        message:
          user.approvalStatus === 'rejected'
            ? 'Your ZeroGate access request was declined by an administrator.'
            : 'Identity verified. Your account is pending administrator approval.',
        user: this.toPublicUser(user),
      };
    }

    return this.createMfaChallengeOrSession(user, 'password', params.ipAddress, params.userAgent, now);
  }

  public loginWithGoogleSso(params: {
    firebaseUid: string;
    email: string;
    displayName: string;
    emailVerified: boolean;
    ipAddress: string;
    userAgent: string;
    nowMs?: number;
  }): AuthChallengeResponse {
    const now = params.nowMs ?? Date.now();
    const email = params.email.trim().toLowerCase();

    if (!params.emailVerified) {
      this.recordAudit(params.firebaseUid, email, 'SSO_DENIED_UNVERIFIED', 'deny', 'Google SSO rejected: email_verified is false.', params.ipAddress, now);
      return {
        status: 'email_verification_required',
        message: 'Google account email must be verified.',
      };
    }

    let uid = this.userIdByEmail.get(email);
    let user: StoredUser;
    if (!uid) {
      const isBootstrapAdmin = email === BOOTSTRAPPED_ADMIN_EMAIL;
      const newId = `fb_${params.firebaseUid.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48)}`;
      user = {
        id: newId,
        email,
        displayName: params.displayName || email.split('@')[0],
        role: isBootstrapAdmin ? 'admin' : 'contractor',
        department: isBootstrapAdmin ? 'Security Operations' : 'Google SSO Federated',
        passwordHash: null,
        emailVerified: true,
        emailVerificationToken: null,
        approvalStatus: isBootstrapAdmin ? 'approved' : 'pending',
        totpSecret: null,
        pendingTotpSecret: null,
        mfaEnrolled: false,
        isDemoAccount: false,
        authProvider: 'google',
        webauthnCredentials: [],
        clientCerts: [],
        failedLoginAttempts: 0,
        lockedUntil: null,
        createdAt: now,
      };
      this.usersById.set(user.id, user);
      this.userIdByEmail.set(email, user.id);
      this.recordAudit(
        user.id,
        user.email,
        'SSO_PROVISIONED',
        isBootstrapAdmin ? 'allow' : 'challenge',
        isBootstrapAdmin ? 'Bootstrapped admin provisioned via Google SSO.' : 'New Google SSO user provisioned; awaiting admin approval.',
        params.ipAddress,
        now,
      );
    } else {
      user = this.usersById.get(uid)!;
      user.emailVerified = true;
    }

    if (user.approvalStatus !== 'approved') {
      return {
        status: 'admin_approval_pending',
        message:
          user.approvalStatus === 'rejected'
            ? 'Your ZeroGate access request was declined by an administrator.'
            : 'Google identity verified. Awaiting administrator approval before session issuance.',
        user: this.toPublicUser(user),
      };
    }

    return this.createMfaChallengeOrSession(user, 'google_sso', params.ipAddress, params.userAgent, now);
  }

  private createMfaChallengeOrSession(
    user: StoredUser,
    primaryMethod: AuthMethod,
    ipAddress: string,
    userAgent: string,
    nowMs = Date.now(),
  ): AuthChallengeResponse {
    const availableMethods: AuthMethod[] = ['totp'];
    if (user.webauthnCredentials.length > 0) availableMethods.push('webauthn');
    if (user.clientCerts.some((c) => isSimulatedCertValid(c, nowMs))) {
      availableMethods.push('mtls_cert_simulated');
    }

    const challengeId = `chl_${crypto.randomBytes(12).toString('hex')}`;
    const challengeToken = signToken(
      {
        typ: 'challenge',
        jti: challengeId,
        sub: user.id,
        email: user.email,
        role: user.role,
        amr: [primaryMethod],
        iat: nowMs,
        exp: nowMs + 5 * 60 * 1000,
      },
      this.signingSecret,
    );

    this.pendingChallenges.set(challengeId, {
      id: challengeId,
      userId: user.id,
      primaryMethod,
      ipAddress,
      userAgent,
      expiresAt: nowMs + 5 * 60 * 1000,
      consumed: false,
    });

    this.recordAudit(
      user.id,
      user.email,
      'MFA_CHALLENGE_ISSUED',
      'challenge',
      `Primary factor (${primaryMethod}) verified; Zero Trust requires second-factor verification.`,
      ipAddress,
      nowMs,
    );

    return {
      status: 'mfa_required',
      challengeToken,
      availableMethods,
      mfaEnrolled: user.mfaEnrolled,
      isDemoAccount: user.isDemoAccount,
      message: user.mfaEnrolled
        ? 'Enter your 6-digit TOTP authenticator code, Passkey, or Client Certificate to complete Zero Trust verification.'
        : 'Enroll TOTP MFA (or register a Passkey / Client Certificate) to complete first-time Zero Trust onboarding.',
      user: this.toPublicUser(user),
    };
  }

  private resolveChallenge(challengeToken: string, nowMs = Date.now()) {
    const claims = verifyToken(challengeToken, this.signingSecret, nowMs);
    if (!claims || claims.typ !== 'challenge') return null;
    const ch = this.pendingChallenges.get(claims.jti);
    if (!ch || ch.consumed || nowMs >= ch.expiresAt) return null;
    const user = this.usersById.get(ch.userId);
    if (!user) return null;
    return { ch, user };
  }

  public beginTotpSetup(params: { userId?: string; challengeToken?: string; nowMs?: number }) {
    const now = params.nowMs ?? Date.now();
    let user: StoredUser | undefined;
    if (params.challengeToken) {
      const resolved = this.resolveChallenge(params.challengeToken, now);
      if (resolved) user = resolved.user;
    } else if (params.userId) {
      user = this.usersById.get(params.userId);
    }
    if (!user) return null;

    const secret = generateTotpSecret();
    user.pendingTotpSecret = secret;
    return {
      secret,
      otpauthUri: generateTotpUri(user.email, 'ZeroGate ZTNA', secret),
    };
  }

  public activateTotpSetup(params: {
    userId?: string;
    challengeToken?: string;
    code: string;
    ipAddress: string;
    userAgent: string;
    nowMs?: number;
  }): { ok: boolean; message: string; authResponse?: AuthChallengeResponse } {
    const now = params.nowMs ?? Date.now();
    let user: StoredUser | undefined;
    let challengeEntry: ReturnType<typeof this.resolveChallenge> = null;

    if (params.challengeToken) {
      challengeEntry = this.resolveChallenge(params.challengeToken, now);
      user = challengeEntry?.user;
    } else if (params.userId) {
      user = this.usersById.get(params.userId);
    }

    if (!user || !user.pendingTotpSecret) {
      return { ok: false, message: 'No pending TOTP enrollment found.' };
    }

    if (!verifyTotpCode(user.pendingTotpSecret, params.code, now)) {
      this.recordAudit(user.id, user.email, 'TOTP_ENROLL_FAILED', 'deny', 'Invalid 6-digit code during TOTP enrollment.', params.ipAddress, now);
      return { ok: false, message: 'Invalid 6-digit verification code. Check your authenticator clock.' };
    }

    user.totpSecret = user.pendingTotpSecret;
    user.pendingTotpSecret = null;
    user.mfaEnrolled = true;
    this.recordAudit(user.id, user.email, 'TOTP_ENROLLED', 'allow', 'RFC 6238 TOTP authenticator enrolled.', params.ipAddress, now);

    if (challengeEntry) {
      challengeEntry.ch.consumed = true;
      const issued = this.issueSession(user, [challengeEntry.ch.primaryMethod, 'totp'], params.ipAddress, params.userAgent, now);
      return {
        ok: true,
        message: 'TOTP enrolled and Zero Trust session issued.',
        authResponse: {
          status: 'authenticated',
          message: 'Authenticated via MFA.',
          token: issued.token,
          session: issued.session,
          user: this.toPublicUser(user),
        },
      };
    }

    return { ok: true, message: 'TOTP authenticator activated.' };
  }

  public verifyTotpChallenge(params: {
    challengeToken: string;
    code: string;
    ipAddress: string;
    userAgent: string;
    nowMs?: number;
  }): AuthChallengeResponse {
    const now = params.nowMs ?? Date.now();
    const resolved = this.resolveChallenge(params.challengeToken, now);
    if (!resolved) {
      return { status: 'mfa_required', message: 'MFA challenge expired or invalid. Please sign in again.' };
    }
    const { ch, user } = resolved;
    if (!user.totpSecret || !user.mfaEnrolled) {
      return { status: 'mfa_required', message: 'TOTP is not enrolled for this account yet.' };
    }

    if (!verifyTotpCode(user.totpSecret, params.code, now)) {
      this.recordAudit(user.id, user.email, 'MFA_TOTP_FAILED', 'deny', 'Invalid 6-digit TOTP code presented.', params.ipAddress, now);
      return {
        status: 'mfa_required',
        challengeToken: params.challengeToken,
        mfaEnrolled: user.mfaEnrolled,
        isDemoAccount: user.isDemoAccount,
        message: 'Invalid 6-digit TOTP code.',
      };
    }

    ch.consumed = true;
    const issued = this.issueSession(user, [ch.primaryMethod, 'totp'], params.ipAddress, params.userAgent, now);
    return {
      status: 'authenticated',
      message: 'Zero Trust verification complete.',
      token: issued.token,
      session: issued.session,
      user: this.toPublicUser(user),
    };
  }

  public getDemoTotpPreview(challengeTokenOrSessionUserId: { challengeToken?: string; userId?: string }, nowMs = Date.now()) {
    let user: StoredUser | undefined;
    if (challengeTokenOrSessionUserId.challengeToken) {
      const resolved = this.resolveChallenge(challengeTokenOrSessionUserId.challengeToken, nowMs);
      user = resolved?.user;
    } else if (challengeTokenOrSessionUserId.userId) {
      user = this.usersById.get(challengeTokenOrSessionUserId.userId);
    }
    if (!user || !user.isDemoAccount || !user.totpSecret) {
      return null;
    }
    const code = computeTotp(user.totpSecret, nowMs);
    const secondsRemaining = 30 - (Math.floor(nowMs / 1000) % 30);
    return { code, secondsRemaining, email: user.email };
  }

  public createWebAuthnOptions(userId?: string, nowMs = Date.now()) {
    const challenge = crypto.randomBytes(32).toString('base64url');
    const challengeId = `wa_${crypto.randomBytes(8).toString('hex')}`;
    this.webauthnChallenges.set(challengeId, {
      challenge,
      userId,
      expiresAt: nowMs + 5 * 60 * 1000,
    });
    const user = userId ? this.usersById.get(userId) : undefined;
    return {
      challengeId,
      challenge,
      rpName: 'ZeroGate ZTNA',
      user: user ? { id: user.id, name: user.email, displayName: user.displayName } : undefined,
      allowCredentials: user
        ? user.webauthnCredentials.map((c) => ({ id: c.id, type: 'public-key' as const }))
        : Array.from(this.usersById.values()).flatMap((u) =>
            u.webauthnCredentials.map((c) => ({ id: c.id, type: 'public-key' as const })),
          ),
    };
  }

  public verifyWebAuthnRegistration(params: {
    userId: string;
    challengeId: string;
    credentialId: string;
    publicKeyB64: string;
    label: string;
    simulated: boolean;
    ipAddress: string;
    nowMs?: number;
  }): { ok: boolean; message: string; user?: PublicUser } {
    const now = params.nowMs ?? Date.now();
    const ch = this.webauthnChallenges.get(params.challengeId);
    if (!ch || ch.userId !== params.userId || now >= ch.expiresAt) {
      return { ok: false, message: 'WebAuthn registration challenge expired.' };
    }
    this.webauthnChallenges.delete(params.challengeId);

    const user = this.usersById.get(params.userId);
    if (!user) return { ok: false, message: 'User not found.' };

    user.webauthnCredentials.push({
      id: params.credentialId.slice(0, 200),
      label: (params.label || 'Platform Passkey').slice(0, 60),
      publicKeyB64: params.publicKeyB64.slice(0, 512),
      counter: 1,
      createdAt: now,
      simulated: Boolean(params.simulated),
    });

    this.recordAudit(
      user.id,
      user.email,
      params.simulated ? 'WEBAUTHN_ENROLLED_SIMULATED' : 'WEBAUTHN_ENROLLED',
      'allow',
      `Passkey "${params.label}" enrolled (${params.simulated ? 'SIMULATED browser fallback' : 'WebAuthn FIDO2'}).`,
      params.ipAddress,
      now,
    );

    return { ok: true, message: 'Passkey registered.', user: this.toPublicUser(user) };
  }

  public verifyWebAuthnLogin(params: {
    challengeId: string;
    credentialId: string;
    email?: string;
    challengeToken?: string;
    simulated: boolean;
    ipAddress: string;
    userAgent: string;
    nowMs?: number;
  }): AuthChallengeResponse {
    const now = params.nowMs ?? Date.now();
    const ch = this.webauthnChallenges.get(params.challengeId);
    if (!ch || now >= ch.expiresAt) {
      return { status: 'mfa_required', message: 'WebAuthn challenge expired.' };
    }
    this.webauthnChallenges.delete(params.challengeId);

    let user: StoredUser | undefined;
    let primaryMethod: AuthMethod = params.simulated ? 'webauthn_simulated' : 'webauthn';

    if (params.challengeToken) {
      const resolved = this.resolveChallenge(params.challengeToken, now);
      if (!resolved) return { status: 'mfa_required', message: 'MFA challenge expired.' };
      user = resolved.user;
      resolved.ch.consumed = true;
    } else {
      user = Array.from(this.usersById.values()).find((u) =>
        u.webauthnCredentials.some((c) => c.id === params.credentialId),
      );
      if (!user && params.email) {
        const uid = this.userIdByEmail.get(params.email.trim().toLowerCase());
        if (uid) user = this.usersById.get(uid);
      }
    }

    if (!user) {
      this.recordAudit('unknown', params.email || 'unknown', 'WEBAUTHN_LOGIN_FAILED', 'deny', 'No matching passkey found.', params.ipAddress, now);
      return { status: 'mfa_required', message: 'Passkey not recognized. Register a passkey first or sign in with password.' };
    }

    if (user.approvalStatus !== 'approved' || !user.emailVerified) {
      return { status: 'admin_approval_pending', message: 'Account requires email verification and admin approval.' };
    }

    const cred = user.webauthnCredentials.find((c) => c.id === params.credentialId);
    if (!cred) {
      this.recordAudit(user.id, user.email, 'WEBAUTHN_LOGIN_FAILED', 'deny', 'Credential ID mismatch.', params.ipAddress, now);
      return { status: 'mfa_required', message: 'Passkey credential does not match this account.' };
    }
    cred.counter += 1;

    const methods: AuthMethod[] = params.challengeToken
      ? ['password', params.simulated ? 'webauthn_simulated' : 'webauthn']
      : [primaryMethod];

    const issued = this.issueSession(user, methods, params.ipAddress, params.userAgent, now);
    return {
      status: 'authenticated',
      message: params.simulated ? 'Authenticated via simulated WebAuthn assertion.' : 'Authenticated via Biometric Passkey.',
      token: issued.token,
      session: issued.session,
      user: this.toPublicUser(user),
    };
  }

  public issueSimulatedCertForUser(userId: string, ipAddress: string, nowMs = Date.now()): SimulatedClientCert | null {
    const user = this.usersById.get(userId);
    if (!user) return null;
    const cert = issueSimulatedClientCert(user.email, user.role, nowMs);
    user.clientCerts.unshift(cert);
    this.recordAudit(user.id, user.email, 'CERT_ISSUED_SIMULATED', 'allow', `Issued simulated mTLS client certificate ${cert.serialNumber}.`, ipAddress, nowMs);
    return cert;
  }

  public revokeSimulatedCert(userId: string, serialNumber: string, ipAddress: string): boolean {
    const user = this.usersById.get(userId);
    if (!user) return false;
    const cert = user.clientCerts.find((c) => c.serialNumber === serialNumber);
    if (!cert) return false;
    cert.revoked = true;
    this.recordAudit(user.id, user.email, 'CERT_REVOKED_SIMULATED', 'deny', `Revoked simulated mTLS client certificate ${serialNumber}.`, ipAddress);
    return true;
  }

  public authenticateWithSimulatedCert(params: {
    email: string;
    serialNumber?: string;
    challengeToken?: string;
    ipAddress: string;
    userAgent: string;
    nowMs?: number;
  }): AuthChallengeResponse {
    const now = params.nowMs ?? Date.now();
    const uid = this.userIdByEmail.get(params.email.trim().toLowerCase());
    if (!uid) {
      return { status: 'mfa_required', message: 'No certificate identity found for this email.' };
    }
    const user = this.usersById.get(uid)!;

    if (!user.emailVerified || user.approvalStatus !== 'approved') {
      return { status: 'admin_approval_pending', message: 'Account requires verification and admin approval.' };
    }

    const cert = params.serialNumber
      ? user.clientCerts.find((c) => c.serialNumber === params.serialNumber)
      : user.clientCerts.find((c) => isSimulatedCertValid(c, now));

    if (!cert || !isSimulatedCertValid(cert, now)) {
      this.recordAudit(user.id, user.email, 'CERT_AUTH_DENIED_SIMULATED', 'deny', 'Client certificate missing, expired, or revoked.', params.ipAddress, now);
      return { status: 'mfa_required', message: 'Simulated client certificate is missing, expired, or revoked.' };
    }

    let methods: AuthMethod[] = ['mtls_cert_simulated'];
    if (params.challengeToken) {
      const resolved = this.resolveChallenge(params.challengeToken, now);
      if (resolved && resolved.user.id === user.id) {
        resolved.ch.consumed = true;
        methods = [resolved.ch.primaryMethod, 'mtls_cert_simulated'];
      }
    }

    const issued = this.issueSession(user, methods, params.ipAddress, params.userAgent, now);
    return {
      status: 'authenticated',
      message: 'Authenticated with simulated mTLS client certificate.',
      token: issued.token,
      session: issued.session,
      user: this.toPublicUser(user),
    };
  }

  public issueSession(
    user: StoredUser,
    authMethods: AuthMethod[],
    ipAddress: string,
    userAgent: string,
    nowMs = Date.now(),
    idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
    absoluteTimeoutMs = DEFAULT_ABSOLUTE_TIMEOUT_MS,
  ): { token: string; session: ZeroGateSession } {
    const sessionId = `ses_${crypto.randomBytes(12).toString('hex')}`;
    const absoluteExpiresAt = nowMs + absoluteTimeoutMs;

    const session: ZeroGateSession = {
      id: sessionId,
      userId: user.id,
      userEmail: user.email,
      userRole: user.role,
      authMethods,
      issuedAt: nowMs,
      lastActivityAt: nowMs,
      idleTimeoutMs,
      absoluteExpiresAt,
      ipAddress,
      userAgent,
      status: 'active',
    };

    this.sessionsById.set(sessionId, session);
    this.tunnelsBySessionId.set(sessionId, {
      connected: true,
      tunnelId: `wg_sim_${crypto.randomBytes(4).toString('hex')}`,
      protocol: 'WireGuard-over-TLS (SIMULATED)',
      cipherSuite: 'ChaCha20-Poly1305 / TLS 1.3',
      gatewayRegion: 'us-west-gateway-01',
      clientVirtualIp: `100.64.18.${20 + (this.sessionsById.size % 200)}`,
      connectorOnline: true,
      establishedAt: nowMs,
      lastHandshakeAt: nowMs,
      bytesTx: 1420,
      bytesRx: 2860,
    });

    const token = signToken(
      {
        typ: 'session',
        jti: sessionId,
        sub: user.id,
        email: user.email,
        role: user.role,
        amr: authMethods,
        iat: nowMs,
        exp: absoluteExpiresAt,
      },
      this.signingSecret,
    );

    this.recordAudit(
      user.id,
      user.email,
      'SESSION_ISSUED',
      'allow',
      `Policy Administrator issued session ${sessionId} with factors [${authMethods.join(', ')}].`,
      ipAddress,
      nowMs,
    );

    return { token, session };
  }

  public validateSession(
    token: string,
    options: { touchActivity?: boolean; nowMs?: number } = {},
  ): { ok: true; session: ZeroGateSession; user: StoredUser } | { ok: false; code: string; message: string } {
    const now = options.nowMs ?? Date.now();
    const claims = verifyToken(token, this.signingSecret, now);
    if (!claims || claims.typ !== 'session') {
      return { ok: false, code: 'INVALID_TOKEN', message: 'Invalid or expired ZeroGate session token.' };
    }

    const session = this.sessionsById.get(claims.jti);
    if (!session) {
      return { ok: false, code: 'SESSION_NOT_FOUND', message: 'Session does not exist.' };
    }

    if (session.status === 'revoked') {
      return {
        ok: false,
        code: 'SESSION_REVOKED',
        message: session.revokeReason || 'Session was revoked by user or security policy.',
      };
    }

    if (now >= session.absoluteExpiresAt) {
      session.status = 'expired';
      return { ok: false, code: 'SESSION_ABSOLUTE_EXPIRED', message: 'Absolute session lifetime exceeded. Re-authentication required.' };
    }

    if (now - session.lastActivityAt >= session.idleTimeoutMs) {
      session.status = 'expired';
      return { ok: false, code: 'SESSION_IDLE_EXPIRED', message: 'Session expired due to inactivity (idle timeout).' };
    }

    const user = this.usersById.get(session.userId);
    if (!user || user.approvalStatus !== 'approved') {
      return { ok: false, code: 'IDENTITY_DISABLED', message: 'User identity is no longer approved.' };
    }

    if (options.touchActivity !== false) {
      session.lastActivityAt = now;
    }

    return { ok: true, session, user };
  }

  public revokeSession(sessionId: string, actorUserId: string, reason: string, ipAddress: string): boolean {
    const session = this.sessionsById.get(sessionId);
    if (!session) return false;
    session.status = 'revoked';
    session.revokeReason = reason;
    this.emitLiveEvent({
      type: 'session_revoked',
      timestamp: Date.now(),
      userId: session.userId,
      sessionId: session.id,
      severity: 'critical',
      outcome: 'deny',
      title: 'Session Revoked',
      detail: reason,
    });
    this.recordAudit(actorUserId, session.userEmail, 'SESSION_REVOKED', 'deny', `Session ${sessionId} revoked: ${reason}`, ipAddress);
    return true;
  }

  public revokeOtherSessions(userId: string, keepSessionId: string, ipAddress: string): number {
    let count = 0;
    const revokedIds: string[] = [];
    for (const session of this.sessionsById.values()) {
      if (session.userId === userId && session.id !== keepSessionId && session.status === 'active') {
        session.status = 'revoked';
        session.revokeReason = 'Revoked all other sessions by user.';
        revokedIds.push(session.id);
        count += 1;
      }
    }
    if (count > 0) {
      const user = this.usersById.get(userId);
      for (const sid of revokedIds) {
        this.emitLiveEvent({
          type: 'session_revoked',
          timestamp: Date.now(),
          userId,
          sessionId: sid,
          severity: 'medium',
          outcome: 'deny',
          title: 'Session Revoked',
          detail: 'Revoked all other sessions by user.',
        });
      }
      this.recordAudit(userId, user?.email || userId, 'SESSIONS_BULK_REVOKED', 'deny', `Revoked ${count} other active session(s).`, ipAddress);
    }
    return count;
  }

  public simulateIdleTimeout(sessionId: string): boolean {
    const session = this.sessionsById.get(sessionId);
    if (!session || session.status !== 'active') return false;
    session.lastActivityAt = Date.now() - session.idleTimeoutMs - 5000;
    return true;
  }

  public getUserSessions(userId: string): ZeroGateSession[] {
    return Array.from(this.sessionsById.values())
      .filter((s) => s.userId === userId)
      .sort((a, b) => b.issuedAt - a.issuedAt);
  }

  public getAllUsersForAdmin(): PublicUser[] {
    return Array.from(this.usersById.values()).map((u) => this.toPublicUser(u));
  }

  public adminUpdateUser(
    targetUserId: string,
    adminUser: StoredUser,
    patch: { approvalStatus?: ApprovalStatus; role?: UserRole },
    ipAddress: string,
  ): PublicUser | null {
    const target = this.usersById.get(targetUserId);
    if (!target) return null;
    if (patch.approvalStatus) {
      target.approvalStatus = patch.approvalStatus;
      this.recordAudit(
        adminUser.id,
        adminUser.email,
        `ADMIN_USER_${patch.approvalStatus.toUpperCase()}`,
        patch.approvalStatus === 'approved' ? 'allow' : 'deny',
        `Admin ${adminUser.email} set ${target.email} approvalStatus to ${patch.approvalStatus}.`,
        ipAddress,
      );
      if (patch.approvalStatus === 'rejected') {
        for (const s of this.sessionsById.values()) {
          if (s.userId === target.id && s.status === 'active') {
            s.status = 'revoked';
            s.revokeReason = 'User approval revoked by administrator.';
          }
        }
      }
    }
    if (patch.role) {
      target.role = patch.role;
      this.recordAudit(
        adminUser.id,
        adminUser.email,
        'ADMIN_ROLE_CHANGED',
        'allow',
        `Admin ${adminUser.email} updated ${target.email} role to ${patch.role}.`,
        ipAddress,
      );
    }
    return this.toPublicUser(target);
  }

  public getAuditLogsForUser(userId: string, isAdmin: boolean, limitCount = 50): AuditEventRecord[] {
    const filtered = isAdmin
      ? this.auditLogs
      : this.auditLogs.filter((l) => l.userId === userId);
    return filtered.slice(-limitCount).reverse();
  }

  private seedDevicesAndPolicies() {
    const now = Date.now();
    const deviceSeeds: Array<{
      id: string;
      userId: string;
      name: string;
      fingerprint: string;
      posture: DevicePosture;
    }> = [
      {
        id: 'dev_admin_mbp',
        userId: 'demo_admin_01',
        name: 'SecOps MacBook Pro 16',
        fingerprint: 'fp_mbp_98a4c1e2',
        posture: {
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
        },
      },
      {
        id: 'dev_emp_linux',
        userId: 'demo_emp_01',
        name: 'Platform ThinkPad X1',
        fingerprint: 'fp_lnx_44b2d901',
        posture: {
          os: 'Ubuntu Linux',
          osVersion: '24.04 LTS',
          browser: 'Firefox',
          browserVersion: '134',
          diskEncrypted: true,
          antivirusActive: true,
          antivirusUpdated: true,
          patchLevel: 'current',
          firewallEnabled: true,
          screenLockEnabled: true,
          managedDevice: true,
        },
      },
      {
        id: 'dev_cont_win',
        userId: 'demo_cont_01',
        name: 'Audit Partner Surface',
        fingerprint: 'fp_win_71f09a3c',
        posture: {
          os: 'Windows',
          osVersion: '11 23H2',
          browser: 'Edge',
          browserVersion: '131',
          diskEncrypted: true,
          antivirusActive: true,
          antivirusUpdated: false,
          patchLevel: 'behind_30d',
          firewallEnabled: true,
          screenLockEnabled: true,
          managedDevice: false,
        },
      },
    ];

    for (const seed of deviceSeeds) {
      const assessed = assessDevicePosture(seed.posture);
      this.devicesById.set(seed.id, {
        id: seed.id,
        userId: seed.userId,
        name: seed.name,
        fingerprint: seed.fingerprint,
        posture: seed.posture,
        postureScore: assessed.postureScore,
        trustLevel: assessed.trustLevel,
        findings: assessed.findings,
        simulatedAgentActive: true,
        registeredAt: now,
        lastCheckedAt: now,
      });
    }

    const policySeeds: ZeroTrustPolicy[] = [
      {
        id: 'pol_global_baseline',
        name: 'Global Zero Trust Baseline',
        description: 'Default perimeter policy enforced on every authenticated session and device.',
        targetScope: 'global',
        allowedRoles: ['admin', 'employee', 'contractor'],
        requireManagedDevice: false,
        minPostureScore: 65,
        requireDiskEncryption: true,
        requireAntivirus: true,
        allowedCountries: ['US', 'CA', 'GB', 'DE', 'JP', 'IN'],
        businessHoursOnly: false,
        stepUpRiskThreshold: 40,
        denyRiskThreshold: 75,
        enabled: true,
        updatedAt: now,
      },
      {
        id: 'pol_hr_portal',
        name: 'HR Workforce Directory Policy',
        description: 'Micro-segmented access rule for HR records (employees and admins only).',
        targetScope: 'hr',
        allowedRoles: ['admin', 'employee'],
        requireManagedDevice: false,
        minPostureScore: 70,
        requireDiskEncryption: true,
        requireAntivirus: true,
        allowedCountries: ['US', 'CA', 'GB', 'DE', 'JP', 'IN'],
        businessHoursOnly: false,
        stepUpRiskThreshold: 35,
        denyRiskThreshold: 70,
        enabled: true,
        updatedAt: now,
      },
      {
        id: 'pol_finance_core',
        name: 'Finance Treasury & Ledger Policy',
        description: 'High-assurance financial policy requiring managed devices and strict posture.',
        targetScope: 'finance',
        allowedRoles: ['admin', 'employee'],
        requireManagedDevice: true,
        minPostureScore: 80,
        requireDiskEncryption: true,
        requireAntivirus: true,
        allowedCountries: ['US', 'CA', 'GB', 'DE'],
        businessHoursOnly: true,
        stepUpRiskThreshold: 30,
        denyRiskThreshold: 65,
        enabled: true,
        updatedAt: now,
      },
      {
        id: 'pol_devops_prod',
        name: 'DevOps Production Cluster Policy',
        description: 'Strict infrastructure policy requiring top device health and low risk.',
        targetScope: 'devops',
        allowedRoles: ['admin', 'employee'],
        requireManagedDevice: true,
        minPostureScore: 85,
        requireDiskEncryption: true,
        requireAntivirus: true,
        allowedCountries: ['US', 'CA', 'DE', 'JP'],
        businessHoursOnly: false,
        stepUpRiskThreshold: 25,
        denyRiskThreshold: 60,
        enabled: true,
        updatedAt: now,
      },
    ];

    for (const pol of policySeeds) {
      this.policiesById.set(pol.id, pol);
    }
  }

  public getUserDevices(userId: string): RegisteredDevice[] {
    return Array.from(this.devicesById.values())
      .filter((d) => d.userId === userId)
      .sort((a, b) => b.lastCheckedAt - a.lastCheckedAt);
  }

  public getAllDevicesForAdmin(): RegisteredDevice[] {
    return Array.from(this.devicesById.values()).sort((a, b) => b.lastCheckedAt - a.lastCheckedAt);
  }

  public registerDevice(params: {
    userId: string;
    userEmail: string;
    name: string;
    fingerprint: string;
    posture: DevicePosture;
    ipAddress: string;
    nowMs?: number;
  }): RegisteredDevice {
    const now = params.nowMs ?? Date.now();
    const existing = Array.from(this.devicesById.values()).find(
      (d) => d.userId === params.userId && d.fingerprint === params.fingerprint,
    );
    const assessed = assessDevicePosture(params.posture);

    if (existing) {
      existing.name = params.name.slice(0, 80);
      existing.posture = params.posture;
      existing.postureScore = assessed.postureScore;
      existing.trustLevel = assessed.trustLevel;
      existing.findings = assessed.findings;
      existing.lastCheckedAt = now;
      this.recordAudit(
        params.userId,
        params.userEmail,
        'DEVICE_POSTURE_SYNCED',
        assessed.trustLevel === 'untrusted' ? 'deny' : 'allow',
        `Synced device "${existing.name}" posture (${assessed.postureScore}/100, ${assessed.trustLevel}).`,
        params.ipAddress,
        now,
      );
      return existing;
    }

    const device: RegisteredDevice = {
      id: `dev_${crypto.randomBytes(6).toString('hex')}`,
      userId: params.userId,
      name: params.name.slice(0, 80),
      fingerprint: params.fingerprint.slice(0, 64),
      posture: params.posture,
      postureScore: assessed.postureScore,
      trustLevel: assessed.trustLevel,
      findings: assessed.findings,
      simulatedAgentActive: true,
      registeredAt: now,
      lastCheckedAt: now,
    };

    this.devicesById.set(device.id, device);
    this.recordAudit(
      params.userId,
      params.userEmail,
      'DEVICE_REGISTERED',
      assessed.trustLevel === 'untrusted' ? 'challenge' : 'allow',
      `Registered endpoint "${device.name}" (${assessed.postureScore}/100, ${assessed.trustLevel}).`,
      params.ipAddress,
      now,
    );
    return device;
  }

  public updateDevicePosture(params: {
    deviceId: string;
    actorUser: StoredUser;
    posturePatch: Partial<DevicePosture>;
    ipAddress: string;
    nowMs?: number;
  }): RegisteredDevice | null {
    const now = params.nowMs ?? Date.now();
    const device = this.devicesById.get(params.deviceId);
    if (!device) return null;
    if (device.userId !== params.actorUser.id && params.actorUser.role !== 'admin') {
      return null;
    }

    const nextPosture: DevicePosture = {
      ...device.posture,
      ...params.posturePatch,
    };
    const assessed = assessDevicePosture(nextPosture);
    device.posture = nextPosture;
    device.postureScore = assessed.postureScore;
    device.trustLevel = assessed.trustLevel;
    device.findings = assessed.findings;
    device.lastCheckedAt = now;

    this.recordAudit(
      params.actorUser.id,
      params.actorUser.email,
      'ENDPOINT_AGENT_POSTURE_UPDATED',
      assessed.trustLevel === 'untrusted' ? 'deny' : assessed.trustLevel === 'conditional' ? 'challenge' : 'allow',
      `Simulated Endpoint Agent updated "${device.name}" -> score ${assessed.postureScore}/100 (${assessed.trustLevel}).`,
      params.ipAddress,
      now,
    );

    this.emitLiveEvent({
      type: 'posture_updated',
      timestamp: now,
      userId: device.userId,
      severity: assessed.trustLevel === 'untrusted' ? 'high' : assessed.trustLevel === 'conditional' ? 'medium' : 'low',
      outcome: assessed.trustLevel === 'untrusted' ? 'deny' : 'allow',
      title: `Posture ${assessed.trustLevel.toUpperCase()}`,
      detail: `${device.name}: ${assessed.postureScore}/100`,
    });

    this.appendTrustSnapshot('posture', `${device.name} (${assessed.postureScore}/100)`, undefined, now);

    return device;
  }

  public getPolicies(): ZeroTrustPolicy[] {
    return Array.from(this.policiesById.values());
  }

  public updatePolicy(
    policyId: string,
    adminUser: StoredUser,
    patch: Partial<Omit<ZeroTrustPolicy, 'id' | 'updatedAt'>>,
    ipAddress: string,
    nowMs = Date.now(),
  ): ZeroTrustPolicy | null {
    const existing = this.policiesById.get(policyId);
    if (!existing) return null;

    const updated: ZeroTrustPolicy = {
      ...existing,
      ...patch,
      id: existing.id,
      updatedAt: nowMs,
    };
    this.policiesById.set(policyId, updated);
    this.emitLiveEvent({
      type: 'policy_updated',
      timestamp: nowMs,
      userId: adminUser.id,
      severity: 'low',
      outcome: 'allow',
      title: `Policy Updated: ${updated.name}`,
      detail: `minPosture=${updated.minPostureScore}, stepUp=${updated.stepUpRiskThreshold}, deny=${updated.denyRiskThreshold}`,
    });
    this.recordAudit(
      adminUser.id,
      adminUser.email,
      'POLICY_UPDATED',
      'allow',
      `Updated policy "${updated.name}" (minPosture=${updated.minPostureScore}, stepUp=${updated.stepUpRiskThreshold}, deny=${updated.denyRiskThreshold}).`,
      ipAddress,
      nowMs,
    );
    return updated;
  }

  public evaluatePolicyEnforcementPoint(params: {
    session: ZeroGateSession;
    user: StoredUser;
    deviceId?: string;
    scope?: PolicyScope;
    context: AccessContext;
    autoRevokeOnDeny?: boolean;
    nowMs?: number;
  }): PolicyEvaluationResult {
    const now = params.nowMs ?? Date.now();
    const targetScope: PolicyScope = params.scope || 'global';
    const policy =
      Array.from(this.policiesById.values()).find((p) => p.targetScope === targetScope) ||
      this.policiesById.get('pol_global_baseline')!;

    const userDevices = this.getUserDevices(params.user.id);
    const device =
      (params.deviceId ? userDevices.find((d) => d.id === params.deviceId) : undefined) ||
      userDevices[0] ||
      null;

    const result = evaluateZeroTrustPolicy({
      user: this.toPublicUser(params.user),
      session: params.session,
      device,
      context: params.context,
      policy,
      nowMs: now,
    });

    params.session.lastRiskScore = result.riskScore;
    if (result.decision === 'require_mfa') {
      params.session.stepUpRequired = true;
    }

    const prevGeo = this.lastGeoByUserId.get(params.user.id);
    if (
      detectImpossibleTravel({
        previousCountry: prevGeo?.country,
        previousSeenAt: prevGeo?.seenAt,
        currentCountry: params.context.country,
        currentSeenAt: now,
      })
    ) {
      this.raiseThreatAlert({
        category: 'impossible_travel',
        severity: 'high',
        title: 'Impossible Travel Velocity Detected',
        detail: `${params.user.email} shifted from ${prevGeo?.country} to ${params.context.country} within <60m (${params.context.ipAddress}).`,
        userId: params.user.id,
        userEmail: params.user.email,
        ipAddress: params.context.ipAddress,
        riskScore: Math.max(result.riskScore, 75),
        nowMs: now,
      });
    }
    this.lastGeoByUserId.set(params.user.id, { country: params.context.country, seenAt: now });

    if (device && device.postureScore < 50) {
      const hasRecentPostureAlert = this.threatAlerts.some(
        (a) =>
          a.category === 'posture_compromise' &&
          a.userId === params.user.id &&
          a.status === 'open' &&
          now - a.detectedAt < 30_000,
      );
      if (!hasRecentPostureAlert) {
        this.raiseThreatAlert({
          category: 'posture_compromise',
          severity: 'high',
          title: 'Endpoint Security Posture Compromised',
          detail: `${device.name} (${params.user.email}) scored ${device.postureScore}/100 (${device.trustLevel}).`,
          userId: params.user.id,
          userEmail: params.user.email,
          ipAddress: params.context.ipAddress,
          riskScore: result.riskScore,
          nowMs: now,
        });
      }
    } else if (params.context.isTorOrVpn || !policy.allowedCountries.includes(params.context.country)) {
      this.raiseThreatAlert({
        category: 'unusual_access',
        severity: result.decision === 'deny' ? 'high' : 'medium',
        title: 'Unusual Network Context Detected',
        detail: `Session for ${params.user.email} flagged in ${params.context.city}, ${params.context.country} (risk ${result.riskScore}/100).`,
        userId: params.user.id,
        userEmail: params.user.email,
        ipAddress: params.context.ipAddress,
        riskScore: result.riskScore,
        nowMs: now,
      });
    }

    if (result.revokedSession && params.autoRevokeOnDeny !== false) {
      params.session.status = 'revoked';
      params.session.revokeReason = `Dynamic Zero Trust revocation: risk score ${result.riskScore}/100 under ${policy.name}.`;
      this.emitLiveEvent({
        type: 'session_revoked',
        timestamp: now,
        userId: params.user.id,
        sessionId: params.session.id,
        severity: 'critical',
        outcome: 'deny',
        title: 'Dynamic Session Revocation',
        detail: params.session.revokeReason,
        riskScore: result.riskScore,
      });
      this.recordAudit(
        params.user.id,
        params.user.email,
        'DYNAMIC_SESSION_REVOKED',
        'deny',
        params.session.revokeReason,
        params.context.ipAddress,
        now,
      );
      this.pushUserNotification(
        params.user.id,
        'critical',
        'session',
        'Session Dynamically Revoked',
        params.session.revokeReason,
        now,
      );
    } else {
      result.revokedSession = false;
      this.recordAudit(
        params.user.id,
        params.user.email,
        'PEP_POLICY_EVALUATED',
        result.decision === 'allow' ? 'allow' : result.decision === 'require_mfa' ? 'challenge' : 'deny',
        `PEP [${policy.name}] -> ${result.decision.toUpperCase()} (posture ${result.postureScore}/100, risk ${result.riskScore}/100).`,
        params.context.ipAddress,
        now,
      );
    }

    this.lastEvaluationBySession.set(params.session.id, result);
    this.appendTrustSnapshot(
      'pep',
      `${policy.name}: ${result.decision.toUpperCase()}`,
      result.riskScore,
      now,
    );
    return result;
  }

  public fulfillSessionStepUpMfa(params: {
    session: ZeroGateSession;
    user: StoredUser;
    code: string;
    ipAddress: string;
    nowMs?: number;
  }): { ok: boolean; message: string } {
    const now = params.nowMs ?? Date.now();
    if (!params.user.totpSecret || !params.user.mfaEnrolled) {
      return { ok: false, message: 'TOTP MFA is not enrolled for this user.' };
    }
    if (!verifyTotpCode(params.user.totpSecret, params.code, now)) {
      this.recordAudit(
        params.user.id,
        params.user.email,
        'STEP_UP_MFA_FAILED',
        'deny',
        'Step-up TOTP verification failed.',
        params.ipAddress,
        now,
      );
      return { ok: false, message: 'Invalid 6-digit TOTP code.' };
    }
    params.session.stepUpRequired = false;
    if (!params.session.authMethods.includes('totp')) {
      params.session.authMethods.push('totp');
    }
    const prevEval = this.lastEvaluationBySession.get(params.session.id);
    if (prevEval && prevEval.decision === 'require_mfa') {
      this.lastEvaluationBySession.set(params.session.id, {
        ...prevEval,
        decision: 'allow',
        stepUpTriggered: false,
        evaluatedAt: now,
        reasons: [
          `Step-up MFA verified for ${prevEval.matchedPolicyName} (posture ${prevEval.postureScore}/100, risk ${prevEval.riskScore}/100).`,
        ],
      });
    }
    this.recordAudit(
      params.user.id,
      params.user.email,
      'STEP_UP_MFA_VERIFIED',
      'allow',
      'Continuous verification step-up MFA satisfied.',
      params.ipAddress,
      now,
    );
    return { ok: true, message: 'Step-up MFA verified. Session elevated.' };
  }

  public getLastEvaluation(sessionId: string): PolicyEvaluationResult | null {
    return this.lastEvaluationBySession.get(sessionId) || null;
  }

  // Phase 3: SDP, App Access Requests, Simulated Encrypted Tunnel, ZTNA Proxy & Demo Internal Apps
  private seedPortalAppsAndDemoData() {
    const now = Date.now();
    this.appCatalog.set('hr', {
      id: 'hr',
      name: 'Workforce HR Portal',
      subtitle: 'Employee directory, clearance records & PTO workflow',
      category: 'People Operations',
      policyId: 'pol_hr_portal',
      connectorId: 'ztna-conn-hr-01',
      connectorHost: 'hr-core.internal:8443',
      tunnelProtocol: 'WireGuard-over-TLS (SIMULATED)',
      dataClassification: 'Confidential',
      minPostureScore: 70,
    });
    this.appCatalog.set('finance', {
      id: 'finance',
      name: 'Finance Treasury & Ledger',
      subtitle: 'Corporate cash accounts & dual-control wire releases',
      category: 'Treasury & Accounting',
      policyId: 'pol_finance_core',
      connectorId: 'ztna-conn-fin-02',
      connectorHost: 'ledger-svc.internal:8443',
      tunnelProtocol: 'WireGuard-over-TLS (SIMULATED)',
      dataClassification: 'Restricted',
      minPostureScore: 80,
    });
    this.appCatalog.set('devops', {
      id: 'devops',
      name: 'DevOps Production Cluster',
      subtitle: 'Kubernetes workloads, canary rollouts & key rotation',
      category: 'Infrastructure & SRE',
      policyId: 'pol_devops_prod',
      connectorId: 'ztna-conn-sre-03',
      connectorHost: 'k8s-ctrl.internal:9443',
      tunnelProtocol: 'WireGuard-over-TLS (SIMULATED)',
      dataClassification: 'Critical Infrastructure',
      minPostureScore: 85,
    });

    // Seed baseline SDP entitlements (admin -> all 3, employee -> HR only, contractor -> none / dark SDP)
    this.appGrantsByUser.set(
      'demo_admin_01',
      new Map<InternalAppId, number | null>([
        ['hr', null],
        ['finance', null],
        ['devops', null],
      ]),
    );
    this.appGrantsByUser.set(
      'demo_emp_01',
      new Map<InternalAppId, number | null>([['hr', null]]),
    );
    this.appGrantsByUser.set('demo_cont_01', new Map<InternalAppId, number | null>());

    this.appRequestsById.set('req_seed_audit_01', {
      id: 'req_seed_audit_01',
      userId: 'demo_cont_01',
      userEmail: 'carlos.contractor@zerogate.io',
      userDisplayName: 'Carlos Mendez',
      userRole: 'contractor',
      appId: 'hr',
      appName: 'Workforce HR Portal',
      justification: 'SOC-2 Type II onboarding evidence sampling (read-only audit window).',
      durationHours: 24,
      status: 'pending',
      createdAt: now - 35 * 60 * 1000,
    });

    this.hrEmployees = [
      { id: 'emp_101', name: 'Marcus Vance', title: 'VP Security Operations', department: 'Security', location: 'San Francisco, US', clearance: 'L4 · Critical' },
      { id: 'emp_102', name: 'Elena Rostova', title: 'Principal SRE', department: 'Platform Engineering', location: 'Seattle, US', clearance: 'L3 · Production' },
      { id: 'emp_103', name: 'Priya Nair', title: 'Controller', department: 'Finance', location: 'New York, US', clearance: 'L3 · Treasury' },
      { id: 'emp_104', name: 'Devon Brooks', title: 'Staff Security Engineer', department: 'Security', location: 'Austin, US', clearance: 'L3 · IAM' },
    ];
    this.hrPtoRequests = [
      { id: 'pto_01', employeeName: 'Elena Rostova', dates: 'Dec 22 – Dec 26', days: 4, status: 'pending' },
      { id: 'pto_02', employeeName: 'Devon Brooks', dates: 'Jan 05 – Jan 07', days: 3, status: 'pending' },
    ];

    this.financeAccounts = [
      { id: 'acct_ops', name: 'Primary Operating Reserve', maskedIban: 'US89 •••• •••• 4419', balanceUsd: 14_820_500, status: 'active' },
      { id: 'acct_pay', name: 'Global Payroll Escrow', maskedIban: 'US41 •••• •••• 9032', balanceUsd: 4_290_000, status: 'active' },
      { id: 'acct_cap', name: 'M&A Restricted Treasury', maskedIban: 'DE12 •••• •••• 7710', balanceUsd: 9_150_000, status: 'audit_hold' },
    ];
    this.financeWires = [
      { id: 'wire_801', beneficiary: 'CloudInfra Global Hosting Ltd.', amountUsd: 148_500, reference: 'INV-2026-1208', status: 'pending_release' },
      { id: 'wire_802', beneficiary: 'Aegis Security Audit LLP', amountUsd: 42_000, reference: 'SOC2-Q4-RET', status: 'pending_release' },
    ];

    this.devopsClusters = [
      { id: 'cls_prod_usw', name: 'prod-us-west-1', region: 'us-west-1', nodes: 24, cpuPercent: 61, status: 'healthy' },
      { id: 'cls_prod_euc', name: 'prod-eu-central-1', region: 'eu-central-1', nodes: 18, cpuPercent: 48, status: 'healthy' },
      { id: 'cls_edge_ap', name: 'edge-ap-northeast-1', region: 'ap-northeast-1', nodes: 12, cpuPercent: 79, status: 'degraded' },
    ];
    this.devopsDeployments = [
      { id: 'dep_pep', service: 'zerogate-pep-gateway', version: 'v3.4.2', environment: 'production', keyRotationAgeDays: 12, canaryEnabled: false },
      { id: 'dep_auth', service: 'idp-token-broker', version: 'v2.9.0', environment: 'production', keyRotationAgeDays: 47, canaryEnabled: true },
    ];
  }

  public getTunnelState(sessionId: string): SecureTunnelState {
    const existing = this.tunnelsBySessionId.get(sessionId);
    if (existing) return existing;
    const created: SecureTunnelState = {
      connected: true,
      tunnelId: `wg_sim_${crypto.randomBytes(4).toString('hex')}`,
      protocol: 'WireGuard-over-TLS (SIMULATED)',
      cipherSuite: 'ChaCha20-Poly1305 / TLS 1.3',
      gatewayRegion: 'us-west-gateway-01',
      clientVirtualIp: '100.64.18.42',
      connectorOnline: true,
      establishedAt: Date.now(),
      lastHandshakeAt: Date.now(),
      bytesTx: 1420,
      bytesRx: 2860,
    };
    this.tunnelsBySessionId.set(sessionId, created);
    return created;
  }

  public setTunnelConnected(
    sessionId: string,
    user: StoredUser,
    connected: boolean,
    ipAddress: string,
    nowMs = Date.now(),
  ): SecureTunnelState {
    const tunnel = this.getTunnelState(sessionId);
    tunnel.connected = connected;
    if (connected) {
      tunnel.tunnelId = tunnel.tunnelId || `wg_sim_${crypto.randomBytes(4).toString('hex')}`;
      tunnel.establishedAt = nowMs;
      tunnel.lastHandshakeAt = nowMs;
      tunnel.connectorOnline = true;
    } else {
      tunnel.lastHandshakeAt = nowMs;
    }

    this.recordAudit(
      user.id,
      user.email,
      connected ? 'ZTNA_TUNNEL_CONNECTED' : 'ZTNA_TUNNEL_DISCONNECTED',
      'allow',
      `Simulated client encrypted tunnel ${connected ? 'established' : 'disconnected'} (${tunnel.tunnelId || 'none'}).`,
      ipAddress,
      nowMs,
    );
    return tunnel;
  }

  private getEffectiveUserGrantExpiry(user: StoredUser, appId: InternalAppId, nowMs = Date.now()): {
    authorized: boolean;
    hasExplicitGrant: boolean;
    expiresAt: number | null;
  } {
    if (user.role === 'admin') {
      return { authorized: true, hasExplicitGrant: true, expiresAt: null };
    }

    const userGrants = this.appGrantsByUser.get(user.id);
    if (userGrants && userGrants.has(appId)) {
      const exp = userGrants.get(appId) ?? null;
      if (exp === null || exp > nowMs) {
        return { authorized: true, hasExplicitGrant: true, expiresAt: exp };
      }
      userGrants.delete(appId);
    }

    // Default employee baseline entitlement for HR unless explicitly revoked
    if (user.role === 'employee' && appId === 'hr' && !userGrants) {
      return { authorized: true, hasExplicitGrant: false, expiresAt: null };
    }

    return { authorized: false, hasExplicitGrant: false, expiresAt: null };
  }

  public getPortalState(user: StoredUser, session: ZeroGateSession, nowMs = Date.now()): {
    visibleApps: InternalAppDescriptor[];
    hiddenAppCount: number;
    requestableApps: Array<{ id: InternalAppId; name: string; category: string }>;
    myRequests: AppAccessRequest[];
    allRequests: AppAccessRequest[];
    tunnel: SecureTunnelState;
  } {
    const visibleApps: InternalAppDescriptor[] = [];
    const requestableApps: Array<{ id: InternalAppId; name: string; category: string }> = [];

    for (const app of this.appCatalog.values()) {
      const grant = this.getEffectiveUserGrantExpiry(user, app.id, nowMs);
      if (grant.authorized) {
        visibleApps.push({ ...app, grantExpiresAt: grant.expiresAt });
      } else {
        requestableApps.push({ id: app.id, name: app.name, category: app.category });
      }
    }

    const allSorted = Array.from(this.appRequestsById.values()).sort((a, b) => b.createdAt - a.createdAt);
    const myRequests = allSorted.filter((r) => r.userId === user.id);

    return {
      visibleApps,
      hiddenAppCount: this.appCatalog.size - visibleApps.length,
      requestableApps,
      myRequests,
      allRequests: user.role === 'admin' ? allSorted : [],
      tunnel: this.getTunnelState(session.id),
    };
  }

  public submitAppAccessRequest(params: {
    user: StoredUser;
    appId: InternalAppId;
    justification: string;
    durationHours: number;
    ipAddress: string;
    nowMs?: number;
  }): { ok: boolean; message: string; request?: AppAccessRequest } {
    const now = params.nowMs ?? Date.now();
    const app = this.appCatalog.get(params.appId);
    if (!app) {
      return { ok: false, message: 'Unknown application resource.' };
    }
    const trimmed = params.justification.trim();
    if (trimmed.length < 8) {
      return { ok: false, message: 'Provide a business justification (at least 8 characters).' };
    }

    const dlpCheck = this.inspectTrafficPayload({
      user: params.user,
      payload: trimmed,
      source: 'Access Request Justification',
      ipAddress: params.ipAddress,
      nowMs: now,
    });
    if (!dlpCheck.clean) {
      return {
        ok: false,
        message: `DLP blocked submission: detected sensitive ${dlpCheck.findings[0].patternName}. Remove sensitive patterns before submitting.`,
      };
    }

    const duplicate = Array.from(this.appRequestsById.values()).find(
      (r) => r.userId === params.user.id && r.appId === params.appId && r.status === 'pending',
    );
    if (duplicate) {
      return { ok: false, message: `You already have a pending access request for ${app.name}.` };
    }

    const reqRecord: AppAccessRequest = {
      id: `req_${crypto.randomBytes(5).toString('hex')}`,
      userId: params.user.id,
      userEmail: params.user.email,
      userDisplayName: params.user.displayName,
      userRole: params.user.role,
      appId: app.id,
      appName: app.name,
      justification: trimmed.slice(0, 280),
      durationHours: Math.max(1, Math.min(168, Math.round(params.durationHours))),
      status: 'pending',
      createdAt: now,
    };

    this.appRequestsById.set(reqRecord.id, reqRecord);
    this.recordAudit(
      params.user.id,
      params.user.email,
      'APP_ACCESS_REQUESTED',
      'challenge',
      `Requested ${reqRecord.durationHours}h access to ${app.name}: "${reqRecord.justification.slice(0, 80)}"`,
      params.ipAddress,
      now,
    );

    return { ok: true, message: `Access request submitted for ${app.name}. Pending admin approval.`, request: reqRecord };
  }

  public decideAppAccessRequest(params: {
    requestId: string;
    adminUser: StoredUser;
    decision: 'approved' | 'rejected';
    note?: string;
    ipAddress: string;
    nowMs?: number;
  }): { ok: boolean; message: string; request?: AppAccessRequest } {
    const now = params.nowMs ?? Date.now();
    const reqRecord = this.appRequestsById.get(params.requestId);
    if (!reqRecord) {
      return { ok: false, message: 'Access request not found.' };
    }

    reqRecord.status = params.decision;
    reqRecord.decidedBy = params.adminUser.email;
    reqRecord.decisionNote = params.note?.trim().slice(0, 200) || undefined;
    reqRecord.decidedAt = now;

    if (params.decision === 'approved') {
      const expiresAt = now + reqRecord.durationHours * 60 * 60 * 1000;
      reqRecord.expiresAt = expiresAt;
      let grants = this.appGrantsByUser.get(reqRecord.userId);
      if (!grants) {
        grants = new Map<InternalAppId, number | null>();
        this.appGrantsByUser.set(reqRecord.userId, grants);
      }
      grants.set(reqRecord.appId, expiresAt);
    }

    this.recordAudit(
      params.adminUser.id,
      params.adminUser.email,
      params.decision === 'approved' ? 'APP_ACCESS_APPROVED' : 'APP_ACCESS_REJECTED',
      params.decision === 'approved' ? 'allow' : 'deny',
      `${params.decision.toUpperCase()} access request ${reqRecord.id} (${reqRecord.userEmail} -> ${reqRecord.appName}).`,
      params.ipAddress,
      now,
    );

    return {
      ok: true,
      message: `${params.decision === 'approved' ? 'Approved' : 'Rejected'} ${reqRecord.userDisplayName}'s access to ${reqRecord.appName}.`,
      request: reqRecord,
    };
  }

  public proxyAppRequest(params: {
    session: ZeroGateSession;
    user: StoredUser;
    appId: InternalAppId;
    deviceId?: string;
    context: AccessContext;
    action?: { actionType: string; targetId?: string };
    nowMs?: number;
  }):
    | { ok: true; data: ProxiedAppResponse }
    | { ok: false; statusCode: number; code: string; message: string; evaluation?: PolicyEvaluationResult } {
    const now = params.nowMs ?? Date.now();
    const app = this.appCatalog.get(params.appId);
    if (!app) {
      return { ok: false, statusCode: 404, code: 'APP_NOT_FOUND', message: 'Application not found.' };
    }

    // 1. Check Simulated Encrypted ZTNA Tunnel
    const tunnel = this.getTunnelState(params.session.id);
    if (!tunnel.connected) {
      this.recordAudit(
        params.user.id,
        params.user.email,
        'PROXY_BLOCKED_NO_TUNNEL',
        'deny',
        `Proxy blocked access to ${app.id}: simulated encrypted client tunnel is disconnected.`,
        params.context.ipAddress,
        now,
      );
      return {
        ok: false,
        statusCode: 403,
        code: 'TUNNEL_DISCONNECTED',
        message: 'Encrypted ZTNA client tunnel (SIMULATED) is disconnected. Connect the tunnel to reach internal connectors.',
      };
    }

    // 1.5. Check Simulated Firewall Rules before SDP / PEP
    const fwBlock = this.evaluateSimulatedFirewall(params.context);
    if (fwBlock) {
      this.recordAudit(
        params.user.id,
        params.user.email,
        'FIREWALL_BLOCKED_SIMULATED',
        'deny',
        `Simulated firewall rule ${fwBlock.id} (${fwBlock.name}) dropped traffic from ${params.context.ipAddress} (${params.context.country}).`,
        params.context.ipAddress,
        now,
      );
      this.raiseThreatAlert({
        category: 'firewall_blocked',
        severity: 'high',
        title: `Firewall Rule Blocked Traffic (${fwBlock.name})`,
        detail: `Simulated perimeter firewall dropped request from ${params.user.email} (${params.context.ipAddress}, ${params.context.country}) to ${app.name}.`,
        userId: params.user.id,
        userEmail: params.user.email,
        ipAddress: params.context.ipAddress,
        riskScore: 80,
        nowMs: now,
      });
      return {
        ok: false,
        statusCode: 403,
        code: 'FIREWALL_BLOCKED',
        message: `Blocked by simulated firewall rule "${fwBlock.name}" (${fwBlock.condition}).`,
      };
    }

    // 2. Check Software-Defined Perimeter (SDP) entitlement before revealing or proxying app
    const grant = this.getEffectiveUserGrantExpiry(params.user, params.appId, now);
    if (!grant.authorized) {
      this.recordAudit(
        params.user.id,
        params.user.email,
        'SDP_UNAUTHORIZED_PROBE',
        'deny',
        `SDP blocked unauthorized probe for segmented resource "${params.appId}" by ${params.user.role}.`,
        params.context.ipAddress,
        now,
      );
      this.raiseThreatAlert({
        category: 'unusual_access',
        severity: 'medium',
        title: 'Unauthorized SDP Resource Probe',
        detail: `${params.user.email} (${params.user.role}) attempted direct proxy access to hidden application "${app.name}".`,
        userId: params.user.id,
        userEmail: params.user.email,
        ipAddress: params.context.ipAddress,
        riskScore: 55,
        nowMs: now,
      });
      return {
        ok: false,
        statusCode: 403,
        code: 'SDP_UNAUTHORIZED',
        message: 'Resource is concealed by Software-Defined Perimeter. Submit an access request for admin approval.',
      };
    }

    // 3. Enforce Micro-Segmented Zero Trust Policy through server PEP
    const policy = this.policiesById.get(app.policyId) || this.policiesById.get('pol_global_baseline')!;
    const userDevices = this.getUserDevices(params.user.id);
    const device =
      (params.deviceId ? userDevices.find((d) => d.id === params.deviceId) : undefined) ||
      userDevices[0] ||
      null;

    const evaluation = evaluateZeroTrustPolicy({
      user: this.toPublicUser(params.user),
      session: params.session,
      device,
      context: params.context,
      policy,
      hasApprovedAppGrant: grant.hasExplicitGrant,
      nowMs: now,
    });

    params.session.lastRiskScore = evaluation.riskScore;
    this.lastEvaluationBySession.set(params.session.id, evaluation);
    this.appendTrustSnapshot(
      'proxy',
      `${app.name}: ${evaluation.decision.toUpperCase()}`,
      evaluation.riskScore,
      now,
    );

    if (evaluation.decision === 'deny') {
      if (evaluation.revokedSession) {
        params.session.status = 'revoked';
        params.session.revokeReason = `Dynamic Zero Trust proxy revocation: risk ${evaluation.riskScore}/100 accessing ${app.name}.`;
      }
      this.recordAudit(
        params.user.id,
        params.user.email,
        'PROXY_PEP_DENIED',
        'deny',
        `PEP denied proxy to ${app.name}: ${evaluation.reasons[0]}`,
        params.context.ipAddress,
        now,
      );
      return {
        ok: false,
        statusCode: 403,
        code: 'PEP_DENIED',
        message: evaluation.reasons[0] || 'Access denied by Zero Trust Policy Enforcement Point.',
        evaluation,
      };
    }

    if (evaluation.decision === 'require_mfa') {
      params.session.stepUpRequired = true;
      this.recordAudit(
        params.user.id,
        params.user.email,
        'PROXY_STEP_UP_REQUIRED',
        'challenge',
        `PEP required step-up MFA before proxying ${app.name} (risk ${evaluation.riskScore}/100).`,
        params.context.ipAddress,
        now,
      );
      return {
        ok: false,
        statusCode: 403,
        code: 'PEP_STEP_UP_REQUIRED',
        message: evaluation.reasons[0] || 'Step-up MFA verification required before accessing this application.',
        evaluation,
      };
    }

    // 4. Optional proxied application mutation
    if (params.action) {
      if (params.appId === 'hr' && (params.action.actionType === 'approve_pto' || params.action.actionType === 'decline_pto')) {
        const pto = this.hrPtoRequests.find((p) => p.id === params.action?.targetId);
        if (pto) {
          pto.status = params.action.actionType === 'approve_pto' ? 'approved' : 'declined';
        }
      } else if (params.appId === 'finance' && params.action.actionType === 'release_wire') {
        const wire = this.financeWires.find((w) => w.id === params.action?.targetId);
        if (wire) {
          wire.status = 'released';
        }
      } else if (params.appId === 'devops' && params.action.actionType === 'rotate_key') {
        const dep = this.devopsDeployments.find((d) => d.id === params.action?.targetId);
        if (dep) {
          dep.keyRotationAgeDays = 0;
        }
      } else if (params.appId === 'devops' && params.action.actionType === 'toggle_canary') {
        const dep = this.devopsDeployments.find((d) => d.id === params.action?.targetId);
        if (dep) {
          dep.canaryEnabled = !dep.canaryEnabled;
        }
      }
    }

    // Update simulated tunnel telemetry counters
    tunnel.lastHandshakeAt = now;
    tunnel.bytesTx += 640;
    tunnel.bytesRx += 3480;

    this.recordAudit(
      params.user.id,
      params.user.email,
      params.action ? 'PROXY_APP_ACTION' : 'PROXY_ACCESS_GRANTED',
      'allow',
      params.action
        ? `Proxied action "${params.action.actionType}" on ${app.name} via ${app.connectorId} (risk ${evaluation.riskScore}/100).`
        : `Proxied browser session to ${app.name} via ${app.connectorId} (posture ${evaluation.postureScore}/100, risk ${evaluation.riskScore}/100).`,
      params.context.ipAddress,
      now,
    );

    const response: ProxiedAppResponse = {
      app: { ...app, grantExpiresAt: grant.expiresAt },
      proxyMeta: {
        requestId: `prx_${crypto.randomBytes(5).toString('hex')}`,
        gatewayNode: 'zerogate-edge-pep-01',
        connectorId: app.connectorId,
        upstreamTarget: app.connectorHost,
        tlsMode: 'HTTPS / TLS 1.3',
        tunnelEncrypted: true,
        latencyMs: 14,
        pepDecision: evaluation,
      },
      tunnel: { ...tunnel },
    };

    if (params.appId === 'hr') {
      response.hrData = {
        employees: this.hrEmployees,
        ptoRequests: this.hrPtoRequests.map((p) => ({ ...p })),
        nextPayrollDate: 'Dec 15, 2026',
      };
    } else if (params.appId === 'finance') {
      response.financeData = {
        accounts: this.financeAccounts,
        wires: this.financeWires.map((w) => ({ ...w })),
        quarterStatus: 'Q4 Close · Dual-Control Active',
      };
    } else if (params.appId === 'devops') {
      response.devopsData = {
        clusters: this.devopsClusters,
        deployments: this.devopsDeployments.map((d) => ({ ...d })),
      };
    }

    return { ok: true, data: response };
  }

  // Phase 4: Security Operations, Threat Detection, DLP, Simulated DNS/Firewall, SIEM & Attack Simulator
  private seedSecOpsControls() {
    const now = Date.now();
    this.dnsBlockRules = [
      {
        id: 'dns_c2_01',
        domain: 'malicious-c2.example',
        category: 'c2',
        enabled: true,
        hits: 3,
        createdAt: now - 3600_000,
      },
      {
        id: 'dns_exfil_02',
        domain: 'exfil-drop.xyz',
        category: 'exfiltration',
        enabled: true,
        hits: 1,
        createdAt: now - 3600_000,
      },
      {
        id: 'dns_phish_03',
        domain: 'phish-zerogate.com',
        category: 'phishing',
        enabled: true,
        hits: 2,
        createdAt: now - 3600_000,
      },
      {
        id: 'dns_tor_04',
        domain: 'tor-proxy-node.onion',
        category: 'anonymizer',
        enabled: true,
        hits: 0,
        createdAt: now - 3600_000,
      },
    ];

    this.firewallRules = [
      {
        id: 'fw_block_tor',
        name: 'FW-101 Block Tor / Anonymizer Exit Relays',
        sourceCidr: '185.220.100.0/22',
        destinationPort: '443 / 8443',
        protocol: 'TCP',
        action: 'deny',
        condition: 'isTorOrVpn == true',
        enabled: true,
        hits: 4,
      },
      {
        id: 'fw_block_embargo_geo',
        name: 'FW-102 Restrict High-Risk Embargoed GeoIP',
        sourceCidr: 'RU / KP GeoIP Pools',
        destinationPort: 'ANY',
        protocol: 'ANY',
        action: 'deny',
        condition: 'country in [RU, KP]',
        enabled: true,
        hits: 2,
      },
      {
        id: 'fw_allow_gateway',
        name: 'FW-103 Allow Authenticated ZTNA Connector Egress',
        sourceCidr: '100.64.0.0/16',
        destinationPort: '8443, 9443',
        protocol: 'TCP',
        action: 'allow',
        condition: 'mTLS + Tunnel Active',
        enabled: true,
        hits: 148,
      },
    ];

    this.threatAlerts = [
      {
        id: 'alt_seed_01',
        category: 'unusual_access',
        severity: 'medium',
        title: 'External Contractor Unpatched Endpoint Detected',
        detail: 'Audit Partner Surface (carlos.contractor@zerogate.io) reported OS patches 30+ days behind (posture 65/100).',
        userId: 'demo_cont_01',
        userEmail: 'carlos.contractor@zerogate.io',
        ipAddress: '10.0.0.22',
        riskScore: 27,
        status: 'open',
        detectedAt: now - 18 * 60_000,
      },
    ];

    this.userNotifications.push({
      id: 'ntf_seed_cont_01',
      userId: 'demo_cont_01',
      severity: 'medium',
      category: 'policy',
      title: 'Device Posture Below HR/Finance Threshold',
      message: 'Your registered endpoint posture is 65/100 (patches 30d behind, unmanaged). Update OS & AV signatures to access segmented apps.',
      timestamp: now - 18 * 60_000,
      read: false,
    });

    this.seedTrustHistoryBaseline(now);
  }

  private pushUserNotification(
    userId: string,
    severity: ThreatSeverity,
    category: UserSecurityNotification['category'],
    title: string,
    message: string,
    nowMs = Date.now(),
  ) {
    this.userNotifications.unshift({
      id: `ntf_${crypto.randomBytes(4).toString('hex')}`,
      userId,
      severity,
      category,
      title,
      message,
      timestamp: nowMs,
      read: false,
    });
    if (this.userNotifications.length > 100) {
      this.userNotifications.length = 100;
    }
  }

  private raiseThreatAlert(params: {
    category: ThreatCategory;
    severity: ThreatSeverity;
    title: string;
    detail: string;
    userId?: string;
    userEmail?: string;
    ipAddress: string;
    riskScore?: number;
    nowMs?: number;
  }): ThreatAlert {
    const now = params.nowMs ?? Date.now();
    const alert: ThreatAlert = {
      id: `alt_${crypto.randomBytes(5).toString('hex')}`,
      category: params.category,
      severity: params.severity,
      title: params.title,
      detail: params.detail,
      userId: params.userId,
      userEmail: params.userEmail,
      ipAddress: params.ipAddress,
      riskScore: params.riskScore,
      status: 'open',
      detectedAt: now,
    };
    this.threatAlerts.unshift(alert);
    if (this.threatAlerts.length > 120) {
      this.threatAlerts.length = 120;
    }
    if (params.userId) {
      this.pushUserNotification(params.userId, params.severity, params.category, params.title, params.detail, now);
    }
    this.emitLiveEvent({
      type: 'alert',
      timestamp: now,
      userId: params.userId,
      severity: params.severity,
      outcome: 'deny',
      title: params.title,
      detail: params.detail,
      riskScore: params.riskScore,
    });
    this.schedulePersist();
    return alert;
  }

  private evaluateSimulatedFirewall(context: AccessContext): FirewallRule | null {
    const torRule = this.firewallRules.find((r) => r.id === 'fw_block_tor');
    if (torRule && torRule.enabled && torRule.action === 'deny' && context.isTorOrVpn) {
      torRule.hits += 1;
      return torRule;
    }
    const geoRule = this.firewallRules.find((r) => r.id === 'fw_block_embargo_geo');
    if (geoRule && geoRule.enabled && geoRule.action === 'deny' && ['RU', 'KP'].includes(context.country)) {
      geoRule.hits += 1;
      return geoRule;
    }
    const allowRule = this.firewallRules.find((r) => r.id === 'fw_allow_gateway');
    if (allowRule && allowRule.enabled) {
      allowRule.hits += 1;
    }
    return null;
  }

  public testSimulatedFirewallPacket(params: {
    actorUser: StoredUser;
    context: AccessContext;
    nowMs?: number;
  }): { allowed: boolean; matchedRule: FirewallRule | null; message: string } {
    const now = params.nowMs ?? Date.now();
    const blocked = this.evaluateSimulatedFirewall(params.context);
    if (blocked) {
      this.recordAudit(
        params.actorUser.id,
        params.actorUser.email,
        'FIREWALL_PACKET_DROPPED_SIMULATED',
        'deny',
        `Firewall rule ${blocked.name} dropped simulated probe (${params.context.ipAddress}, ${params.context.country}).`,
        params.context.ipAddress,
        now,
      );
      this.raiseThreatAlert({
        category: 'firewall_blocked',
        severity: 'high',
        title: `Firewall Rule Triggered: ${blocked.name}`,
        detail: `Simulated packet from ${params.context.ipAddress} (${params.context.country}) blocked by ${blocked.name}.`,
        userId: params.actorUser.id,
        userEmail: params.actorUser.email,
        ipAddress: params.context.ipAddress,
        riskScore: 75,
        nowMs: now,
      });
      return {
        allowed: false,
        matchedRule: { ...blocked },
        message: `Packet DROPPED by ${blocked.name} (${blocked.condition}).`,
      };
    }
    const allowRule = this.firewallRules.find((r) => r.id === 'fw_allow_gateway') || null;
    return {
      allowed: true,
      matchedRule: allowRule ? { ...allowRule } : null,
      message: `Packet ALLOWED via ${allowRule?.name || 'Default ZTNA Egress'}.`,
    };
  }

  public toggleFirewallRule(ruleId: string, adminUser: StoredUser, ipAddress: string): FirewallRule | null {
    const rule = this.firewallRules.find((r) => r.id === ruleId);
    if (!rule) return null;
    rule.enabled = !rule.enabled;
    this.recordAudit(
      adminUser.id,
      adminUser.email,
      'FIREWALL_RULE_TOGGLED_SIMULATED',
      'allow',
      `Admin ${adminUser.email} ${rule.enabled ? 'enabled' : 'disabled'} simulated firewall rule ${rule.name}.`,
      ipAddress,
    );
    return { ...rule };
  }

  public testSimulatedDnsLookup(params: {
    actorUser: StoredUser;
    domain: string;
    ipAddress: string;
    nowMs?: number;
  }): { allowed: boolean; matchedRule: DnsBlockRule | null; domain: string; message: string } {
    const now = params.nowMs ?? Date.now();
    const normalized = params.domain.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    const matched = this.dnsBlockRules.find(
      (r) => r.enabled && (normalized === r.domain || normalized.endsWith(`.${r.domain}`)),
    );
    if (matched) {
      matched.hits += 1;
      this.recordAudit(
        params.actorUser.id,
        params.actorUser.email,
        'DNS_SINKHOLE_BLOCKED_SIMULATED',
        'deny',
        `Simulated DNS security blocked lookup to "${normalized}" (${matched.category}).`,
        params.ipAddress,
        now,
      );
      this.raiseThreatAlert({
        category: 'dns_blocked',
        severity: matched.category === 'c2' || matched.category === 'exfiltration' ? 'critical' : 'high',
        title: `Blocked Malicious DNS Query (${matched.category.toUpperCase()})`,
        detail: `User ${params.actorUser.email} resolved sinkholed domain "${normalized}" (${matched.domain}).`,
        userId: params.actorUser.id,
        userEmail: params.actorUser.email,
        ipAddress: params.ipAddress,
        riskScore: 85,
        nowMs: now,
      });
      return {
        allowed: false,
        matchedRule: { ...matched },
        domain: normalized,
        message: `DNS Sinkhole BLOCKED "${normalized}" (matched ${matched.category} blocklist entry ${matched.domain}).`,
      };
    }
    return {
      allowed: true,
      matchedRule: null,
      domain: normalized,
      message: `DNS resolution ALLOWED for "${normalized}" (no blocklist match).`,
    };
  }

  public addOrToggleDnsRule(params: {
    adminUser: StoredUser;
    ruleId?: string;
    domain?: string;
    category?: DnsBlockRule['category'];
    ipAddress: string;
  }): DnsBlockRule | null {
    if (params.ruleId) {
      const existing = this.dnsBlockRules.find((r) => r.id === params.ruleId);
      if (!existing) return null;
      existing.enabled = !existing.enabled;
      this.recordAudit(
        params.adminUser.id,
        params.adminUser.email,
        'DNS_RULE_TOGGLED_SIMULATED',
        'allow',
        `Admin ${existing.enabled ? 'enabled' : 'disabled'} DNS block for ${existing.domain}.`,
        params.ipAddress,
      );
      return { ...existing };
    }
    const cleanDomain = (params.domain || '').trim().toLowerCase();
    if (!cleanDomain || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleanDomain)) {
      return null;
    }
    const created: DnsBlockRule = {
      id: `dns_${crypto.randomBytes(4).toString('hex')}`,
      domain: cleanDomain,
      category: params.category || 'c2',
      enabled: true,
      hits: 0,
      createdAt: Date.now(),
    };
    this.dnsBlockRules.unshift(created);
    this.recordAudit(
      params.adminUser.id,
      params.adminUser.email,
      'DNS_RULE_ADDED_SIMULATED',
      'allow',
      `Admin added simulated DNS blocklist domain "${created.domain}" (${created.category}).`,
      params.ipAddress,
    );
    return { ...created };
  }

  public inspectTrafficPayload(params: {
    user: StoredUser;
    payload: string;
    source: string;
    ipAddress: string;
    nowMs?: number;
  }): DlpInspectionResult {
    const now = params.nowMs ?? Date.now();
    const res = inspectTrafficForDlp(params.payload, now);
    if (!res.clean) {
      this.dlpBlockedCount += 1;
      const summary = res.findings.map((f) => `${f.patternName} (${f.maskedSample})`).join(', ');
      this.recordAudit(
        params.user.id,
        params.user.email,
        'DLP_VIOLATION_BLOCKED',
        'deny',
        `DLP blocked ${params.source} containing sensitive data: ${summary}.`,
        params.ipAddress,
        now,
      );
      this.raiseThreatAlert({
        category: 'dlp_violation',
        severity: res.findings.some((f) => f.severity === 'critical') ? 'critical' : 'high',
        title: `DLP Sensitive Data Intercepted (${params.source})`,
        detail: `Blocked outbound payload from ${params.user.email}: ${summary}.`,
        userId: params.user.id,
        userEmail: params.user.email,
        ipAddress: params.ipAddress,
        riskScore: 78,
        nowMs: now,
      });
    }
    return res;
  }

  public updateThreatAlertStatus(params: {
    alertId: string;
    adminUser: StoredUser;
    status: 'acknowledged' | 'resolved';
    ipAddress: string;
    nowMs?: number;
  }): ThreatAlert | null {
    const now = params.nowMs ?? Date.now();
    const alert = this.threatAlerts.find((a) => a.id === params.alertId);
    if (!alert) return null;
    alert.status = params.status;
    if (params.status === 'resolved') {
      alert.resolvedAt = now;
      alert.resolvedBy = params.adminUser.email;
    }
    this.recordAudit(
      params.adminUser.id,
      params.adminUser.email,
      'THREAT_ALERT_UPDATED',
      'allow',
      `Admin ${params.adminUser.email} marked alert "${alert.title}" as ${params.status}.`,
      params.ipAddress,
      now,
    );
    return { ...alert };
  }

  public markNotificationRead(userId: string, notificationId?: string): void {
    for (const n of this.userNotifications) {
      if (n.userId === userId && (!notificationId || n.id === notificationId)) {
        n.read = true;
      }
    }
  }

  public getSecOpsOverview(user: StoredUser): SecOpsOverviewResponse {
    const isAdmin = user.role === 'admin';
    const allSessions = Array.from(this.sessionsById.values()).sort((a, b) => b.lastActivityAt - a.lastActivityAt);
    const activeSessions = allSessions.filter((s) => s.status === 'active');
    const devices = Array.from(this.devicesById.values());
    const users = Array.from(this.usersById.values());
    const avgRisk =
      activeSessions.length > 0
        ? Math.round(
            activeSessions.reduce((acc, s) => acc + (s.lastRiskScore ?? 0), 0) / activeSessions.length,
          )
        : 0;

    return {
      alerts: isAdmin
        ? this.threatAlerts.map((a) => ({ ...a }))
        : this.threatAlerts.filter((a) => a.userId === user.id).map((a) => ({ ...a })),
      dnsRules: this.dnsBlockRules.map((r) => ({ ...r })),
      firewallRules: this.firewallRules.map((r) => ({ ...r })),
      liveSessions: isAdmin ? allSessions : allSessions.filter((s) => s.userId === user.id),
      siemDeliveries: isAdmin ? this.siemDeliveries.slice(0, 20) : [],
      dlpBlockedCount: this.dlpBlockedCount,
      fleetSummary: {
        totalUsers: users.length,
        pendingUsers: users.filter((u) => u.approvalStatus === 'pending').length,
        totalDevices: devices.length,
        untrustedDevices: devices.filter((d) => d.trustLevel === 'untrusted').length,
        activeSessions: activeSessions.length,
        pendingAppRequests: Array.from(this.appRequestsById.values()).filter((r) => r.status === 'pending').length,
        openAlerts: this.threatAlerts.filter((a) => a.status === 'open').length,
        averageRiskScore: avgRisk,
      },
      userNotifications: this.userNotifications.filter((n) => n.userId === user.id).slice(0, 25),
    };
  }

  private formatTrendLabel(ts: number, range: AnalyticsTimeRange): string {
    const d = new Date(ts);
    if (range === '24h') {
      return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }
    return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
  }

  private computeFleetAverages(riskOverride?: number): {
    postureAvg: number;
    riskAvg: number;
    fleetTrustScore: number;
  } {
    const devices = Array.from(this.devicesById.values());
    const postureAvg =
      devices.length > 0
        ? Math.round(devices.reduce((acc, d) => acc + d.postureScore, 0) / devices.length)
        : 85;
    const activeSessions = Array.from(this.sessionsById.values()).filter((s) => s.status === 'active');
    const computedSessionRisk =
      activeSessions.length > 0
        ? Math.round(
            activeSessions.reduce((acc, s) => acc + (s.lastRiskScore ?? 12), 0) / activeSessions.length,
          )
        : 14;
    const riskAvg = typeof riskOverride === 'number' ? Math.round((computedSessionRisk + riskOverride) / 2) : computedSessionRisk;
    const fleetTrustScore = Math.max(0, Math.min(100, Math.round(postureAvg * 0.6 + (100 - riskAvg) * 0.4)));
    return { postureAvg, riskAvg, fleetTrustScore };
  }

  private seedTrustHistoryBaseline(now = Date.now()) {
    const dayMs = 24 * 60 * 60 * 1000;
    const hourMs = 60 * 60 * 1000;
    const samples: Array<{
      offsetMs: number;
      fleetTrustScore: number;
      postureAvg: number;
      riskAvg: number;
      eventSource: TrustTrendPoint['eventSource'];
      note: string;
    }> = [
      { offsetMs: 28 * dayMs, fleetTrustScore: 76, postureAvg: 78, riskAvg: 27, eventSource: 'baseline', note: 'Initial fleet onboarding' },
      { offsetMs: 24 * dayMs, fleetTrustScore: 79, postureAvg: 81, riskAvg: 24, eventSource: 'posture', note: 'MDM disk encryption rollout' },
      { offsetMs: 19 * dayMs, fleetTrustScore: 74, postureAvg: 77, riskAvg: 30, eventSource: 'pep', note: 'Contractor patch drift detected' },
      { offsetMs: 14 * dayMs, fleetTrustScore: 82, postureAvg: 84, riskAvg: 21, eventSource: 'posture', note: 'OS patch baseline remediation' },
      { offsetMs: 10 * dayMs, fleetTrustScore: 85, postureAvg: 86, riskAvg: 17, eventSource: 'baseline', note: 'WebAuthn MFA enforcement enabled' },
      { offsetMs: 6 * dayMs, fleetTrustScore: 81, postureAvg: 83, riskAvg: 22, eventSource: 'proxy', note: 'Off-hours anomaly step-up' },
      { offsetMs: 4 * dayMs, fleetTrustScore: 84, postureAvg: 86, riskAvg: 19, eventSource: 'posture', note: 'Endpoint AV signatures synced' },
      { offsetMs: 2 * dayMs, fleetTrustScore: 87, postureAvg: 88, riskAvg: 15, eventSource: 'baseline', note: 'Trusted posture steady state' },
      { offsetMs: 18 * hourMs, fleetTrustScore: 85, postureAvg: 87, riskAvg: 18, eventSource: 'pep', note: 'Continuous PEP verification' },
      { offsetMs: 12 * hourMs, fleetTrustScore: 83, postureAvg: 85, riskAvg: 20, eventSource: 'proxy', note: 'Contractor endpoint 30d behind' },
      { offsetMs: 6 * hourMs, fleetTrustScore: 86, postureAvg: 88, riskAvg: 17, eventSource: 'posture', note: 'Hourly device posture heartbeat' },
      { offsetMs: 2 * hourMs, fleetTrustScore: 88, postureAvg: 89, riskAvg: 14, eventSource: 'baseline', note: 'Verified mTLS + TOTP posture' },
    ];

    this.trustHistory = samples.map((s, idx) => {
      const ts = now - s.offsetMs;
      return {
        id: `trust_seed_${idx + 1}`,
        timestamp: ts,
        label: this.formatTrendLabel(ts, '7d'),
        fleetTrustScore: s.fleetTrustScore,
        postureAvg: s.postureAvg,
        riskAvg: s.riskAvg,
        eventSource: s.eventSource,
        note: s.note,
      };
    });
  }

  private appendTrustSnapshot(
    eventSource: TrustTrendPoint['eventSource'],
    note: string,
    riskOverride?: number,
    now = Date.now(),
  ) {
    const { postureAvg, riskAvg, fleetTrustScore } = this.computeFleetAverages(riskOverride);
    const point: TrustTrendPoint = {
      id: `trust_${now}_${crypto.randomBytes(3).toString('hex')}`,
      timestamp: now,
      label: this.formatTrendLabel(now, '24h'),
      fleetTrustScore,
      postureAvg,
      riskAvg,
      eventSource,
      note,
    };
    this.trustHistory.push(point);
    if (this.trustHistory.length > 180) {
      this.trustHistory = this.trustHistory.slice(-180);
    }
  }

  private categorizeViolation(action: string, detail: string): {
    category: string;
    bucket: 'postureDeficit' | 'networkContext' | 'rbacOrMfa' | 'threatOrDlp';
    severity: ThreatSeverity;
  } {
    const text = `${action} ${detail}`.toUpperCase();
    if (text.includes('POSTURE') || text.includes('ENCRYPTION') || text.includes('ANTIVIRUS') || text.includes('PATCH')) {
      return { category: 'Posture & Encryption', bucket: 'postureDeficit', severity: 'high' };
    }
    if (text.includes('FIREWALL') || text.includes('DNS') || text.includes('COUNTRY') || text.includes('TOR') || text.includes('TRAVEL') || text.includes('TUNNEL')) {
      return { category: 'Geo / Network / Firewall', bucket: 'networkContext', severity: 'high' };
    }
    if (text.includes('DLP') || text.includes('EXFIL') || text.includes('BRUTE') || text.includes('LOCKED')) {
      return { category: 'DLP & Threat Detection', bucket: 'threatOrDlp', severity: 'critical' };
    }
    return { category: 'RBAC & Step-Up MFA', bucket: 'rbacOrMfa', severity: 'medium' };
  }

  public getAnalyticsOverview(user: StoredUser, range: AnalyticsTimeRange = '7d'): AnalyticsOverviewResponse {
    const now = Date.now();
    const isAdmin = user.role === 'admin';
    const rangeMs =
      range === '24h' ? 24 * 60 * 60 * 1000 : range === '7d' ? 7 * 24 * 60 * 60 * 1000 : 30 * 24 * 60 * 60 * 1000;
    const windowStart = now - rangeMs;

    if (this.trustHistory.length === 0) {
      this.seedTrustHistoryBaseline(now);
    }

    const filteredRequests = Array.from(this.appRequestsById.values())
      .filter((r) => isAdmin || r.userId === user.id)
      .sort((a, b) => b.createdAt - a.createdAt);

    const totalAppRequests = filteredRequests.length;
    const pendingRequests = filteredRequests.filter((r) => r.status === 'pending').length;
    const decidedRequests = filteredRequests.filter((r) => r.status !== 'pending');
    const approvedRequests = filteredRequests.filter((r) => r.status === 'approved').length;
    const approvalRatePercent =
      decidedRequests.length > 0 ? Math.round((approvedRequests / decidedRequests.length) * 100) : 100;

    // App Access Breakdown combining access requests + live proxy audit logs
    const scopedAudits = isAdmin ? this.auditLogs : this.auditLogs.filter((a) => a.userId === user.id);
    const appAccessBreakdown: AppAccessStatItem[] = Array.from(this.appCatalog.values()).map((app) => {
      const appReqs = filteredRequests.filter((r) => r.appId === app.id);
      const pendingCount = appReqs.filter((r) => r.status === 'pending').length;
      const approvedCount = appReqs.filter((r) => r.status === 'approved').length;
      const rejectedCount = appReqs.filter((r) => r.status === 'rejected').length;

      const appToken = app.id.toUpperCase();
      const appNameLower = app.name.toLowerCase();
      const matchingAudits = scopedAudits.filter(
        (a) =>
          (a.action.startsWith('PROXY_') || a.action.startsWith('SDP_') || a.action.startsWith('FIREWALL_')) &&
          (a.detail.toLowerCase().includes(appNameLower) || a.detail.toLowerCase().includes(` ${app.id}:`) || a.detail.includes(appToken)),
      );
      const proxiedAllows = matchingAudits.filter((a) => a.action === 'PROXY_APP_ACCESSED' || a.action === 'PROXY_APP_ACTION').length;
      const proxiedDenies = matchingAudits.filter((a) => a.outcome === 'deny' || a.outcome === 'challenge').length;
      const totalActivity = pendingCount + approvedCount + rejectedCount + proxiedAllows + proxiedDenies;

      return {
        appId: app.id,
        appName: app.name,
        category: app.category,
        pendingCount,
        approvedCount,
        rejectedCount,
        proxiedAllows,
        proxiedDenies,
        totalActivity,
      };
    });

    // Policy violations from audit logs + threat alerts
    const violationAudits = scopedAudits
      .filter((a) => a.outcome === 'deny' || a.outcome === 'challenge')
      .slice()
      .reverse();

    const scopedAlerts = isAdmin
      ? this.threatAlerts
      : this.threatAlerts.filter((a) => a.userId === user.id);

    const recentViolations: RecentViolationItem[] = violationAudits.slice(0, 30).map((a) => {
      const cat = this.categorizeViolation(a.action, a.detail);
      return {
        id: a.id,
        timestamp: a.timestamp,
        source: a.action,
        category: cat.category,
        userEmail: a.userEmail,
        detail: a.detail,
        outcome: a.outcome === 'challenge' ? 'challenge' : 'deny',
      };
    });

    // Add historical seeded baseline buckets + live violation timestamps
    const bucketCount = range === '24h' ? 6 : range === '7d' ? 7 : 6;
    const bucketWidth = rangeMs / bucketCount;
    const baselineSeeds: Array<{ postureDeficit: number; networkContext: number; rbacOrMfa: number; threatOrDlp: number }> =
      range === '24h'
        ? [
            { postureDeficit: 1, networkContext: 1, rbacOrMfa: 1, threatOrDlp: 0 },
            { postureDeficit: 0, networkContext: 2, rbacOrMfa: 1, threatOrDlp: 0 },
            { postureDeficit: 2, networkContext: 1, rbacOrMfa: 0, threatOrDlp: 1 },
            { postureDeficit: 1, networkContext: 1, rbacOrMfa: 2, threatOrDlp: 0 },
            { postureDeficit: 1, networkContext: 0, rbacOrMfa: 1, threatOrDlp: 1 },
            { postureDeficit: 1, networkContext: 1, rbacOrMfa: 0, threatOrDlp: 0 },
          ]
        : range === '7d'
          ? [
              { postureDeficit: 2, networkContext: 1, rbacOrMfa: 2, threatOrDlp: 1 },
              { postureDeficit: 1, networkContext: 3, rbacOrMfa: 1, threatOrDlp: 0 },
              { postureDeficit: 3, networkContext: 2, rbacOrMfa: 2, threatOrDlp: 1 },
              { postureDeficit: 1, networkContext: 1, rbacOrMfa: 3, threatOrDlp: 1 },
              { postureDeficit: 2, networkContext: 2, rbacOrMfa: 1, threatOrDlp: 0 },
              { postureDeficit: 1, networkContext: 2, rbacOrMfa: 1, threatOrDlp: 1 },
              { postureDeficit: 1, networkContext: 1, rbacOrMfa: 1, threatOrDlp: 0 },
            ]
          : [
              { postureDeficit: 6, networkContext: 5, rbacOrMfa: 4, threatOrDlp: 2 },
              { postureDeficit: 5, networkContext: 7, rbacOrMfa: 6, threatOrDlp: 3 },
              { postureDeficit: 8, networkContext: 4, rbacOrMfa: 5, threatOrDlp: 2 },
              { postureDeficit: 4, networkContext: 6, rbacOrMfa: 4, threatOrDlp: 3 },
              { postureDeficit: 5, networkContext: 5, rbacOrMfa: 3, threatOrDlp: 2 },
              { postureDeficit: 3, networkContext: 4, rbacOrMfa: 4, threatOrDlp: 1 },
            ];

    const violationTrend: PolicyViolationSeriesPoint[] = Array.from({ length: bucketCount }, (_, idx) => {
      const start = windowStart + idx * bucketWidth;
      const end = idx === bucketCount - 1 ? now + 1 : windowStart + (idx + 1) * bucketWidth;
      const seed = baselineSeeds[idx] || { postureDeficit: 0, networkContext: 0, rbacOrMfa: 0, threatOrDlp: 0 };
      const point: PolicyViolationSeriesPoint = {
        label: this.formatTrendLabel(end - 1, range),
        timestamp: start,
        postureDeficit: seed.postureDeficit,
        networkContext: seed.networkContext,
        rbacOrMfa: seed.rbacOrMfa,
        threatOrDlp: seed.threatOrDlp,
        total: 0,
      };

      for (const a of violationAudits) {
        if (a.timestamp >= start && a.timestamp < end) {
          const cat = this.categorizeViolation(a.action, a.detail);
          point[cat.bucket] += 1;
        }
      }
      for (const al of scopedAlerts) {
        if (al.detectedAt >= start && al.detectedAt < end) {
          const cat = this.categorizeViolation(al.category, al.detail);
          point[cat.bucket] += 1;
        }
      }
      if (idx === bucketCount - 1 && this.dlpBlockedCount > 0) {
        point.threatOrDlp += this.dlpBlockedCount;
      }

      point.total = point.postureDeficit + point.networkContext + point.rbacOrMfa + point.threatOrDlp;
      return point;
    });

    const catTotals = {
      postureDeficit: violationTrend.reduce((s, p) => s + p.postureDeficit, 0),
      networkContext: violationTrend.reduce((s, p) => s + p.networkContext, 0),
      rbacOrMfa: violationTrend.reduce((s, p) => s + p.rbacOrMfa, 0),
      threatOrDlp: violationTrend.reduce((s, p) => s + p.threatOrDlp, 0),
    };
    const totalPolicyViolations =
      catTotals.postureDeficit + catTotals.networkContext + catTotals.rbacOrMfa + catTotals.threatOrDlp;
    const safeDenom = Math.max(1, totalPolicyViolations);

    const rawCategories: PolicyViolationCategoryItem[] = [
      {
        category: 'Posture & Encryption',
        count: catTotals.postureDeficit,
        severity: 'high',
        sharePercent: Math.round((catTotals.postureDeficit / safeDenom) * 100),
      },
      {
        category: 'Geo / Network / Firewall',
        count: catTotals.networkContext,
        severity: 'high',
        sharePercent: Math.round((catTotals.networkContext / safeDenom) * 100),
      },
      {
        category: 'RBAC & Step-Up MFA',
        count: catTotals.rbacOrMfa,
        severity: 'medium',
        sharePercent: Math.round((catTotals.rbacOrMfa / safeDenom) * 100),
      },
      {
        category: 'DLP & Threat Detection',
        count: catTotals.threatOrDlp,
        severity: 'critical',
        sharePercent: Math.round((catTotals.threatOrDlp / safeDenom) * 100),
      },
    ];
    const violationCategories = rawCategories.sort((a, b) => b.count - a.count);

    // Historical + live Trust Score Trend
    const liveCurrent = this.computeFleetAverages();
    const windowedTrust = this.trustHistory
      .filter((p) => p.timestamp >= windowStart)
      .map((p) => ({
        ...p,
        label: this.formatTrendLabel(p.timestamp, range),
      }));

    const livePoint: TrustTrendPoint = {
      id: `trust_now_${now}`,
      timestamp: now,
      label: range === '24h' ? 'Now' : 'Today',
      fleetTrustScore: liveCurrent.fleetTrustScore,
      postureAvg: liveCurrent.postureAvg,
      riskAvg: liveCurrent.riskAvg,
      eventSource: 'baseline',
      note: 'Current live fleet snapshot',
    };

    const trustTrend = [...windowedTrust, livePoint].slice(-24);
    const firstScore = trustTrend[0]?.fleetTrustScore ?? liveCurrent.fleetTrustScore;
    const trustScoreDelta = liveCurrent.fleetTrustScore - firstScore;
    const blockedRequests =
      violationAudits.filter((a) => a.outcome === 'deny').length +
      appAccessBreakdown.reduce((acc, a) => acc + a.proxiedDenies, 0);

    return {
      range,
      generatedAt: now,
      summary: {
        totalAppRequests,
        pendingRequests,
        approvalRatePercent,
        totalPolicyViolations,
        blockedRequests,
        currentTrustScore: liveCurrent.fleetTrustScore,
        trustScoreDelta,
        avgPostureScore: liveCurrent.postureAvg,
      },
      trustTrend,
      appAccessBreakdown,
      recentAccessRequests: filteredRequests.slice(0, 25),
      violationTrend,
      violationCategories,
      recentViolations,
    };
  }

  public buildSiemExportBundle() {
    const now = Date.now();
    return {
      schema: 'zerogate.siem.v1',
      exportedAt: new Date(now).toISOString(),
      integrity: this.verifyAuditChain(),
      summary: {
        totalAuditEvents: this.auditLogs.length,
        openAlerts: this.threatAlerts.filter((a) => a.status === 'open').length,
        dlpBlockedCount: this.dlpBlockedCount,
      },
      alerts: this.threatAlerts.slice(0, 100),
      auditEvents: this.auditLogs.slice(-200).reverse(),
      firewallRules: this.firewallRules,
      dnsRules: this.dnsBlockRules,
    };
  }

  public async dispatchSiemWebhook(params: {
    targetUrl: string;
    simulatedReceiver: boolean;
    adminUser: StoredUser;
    ipAddress: string;
  }): Promise<SiemWebhookDelivery> {
    const now = Date.now();
    const bundle = this.buildSiemExportBundle();
    const eventCount = bundle.auditEvents.length + bundle.alerts.length;

    if (params.simulatedReceiver) {
      const delivery: SiemWebhookDelivery = {
        id: `siem_${crypto.randomBytes(4).toString('hex')}`,
        targetUrl: 'https://siem-collector.local.simulated/v1/ingest (SIMULATED)',
        eventCount,
        status: 'simulated',
        httpStatus: 202,
        message: `Dispatched ${eventCount} SIEM JSON records to simulated receiver.`,
        dispatchedAt: now,
      };
      this.siemDeliveries.unshift(delivery);
      this.recordAudit(
        params.adminUser.id,
        params.adminUser.email,
        'SIEM_WEBHOOK_DISPATCHED_SIMULATED',
        'allow',
        delivery.message,
        params.ipAddress,
        now,
      );
      return delivery;
    }

    const validated = validateSiemWebhookUrl(params.targetUrl);
    if (!validated.ok) {
      const failed: SiemWebhookDelivery = {
        id: `siem_${crypto.randomBytes(4).toString('hex')}`,
        targetUrl: params.targetUrl.slice(0, 180),
        eventCount,
        status: 'failed',
        message: validated.reason,
        dispatchedAt: now,
      };
      this.siemDeliveries.unshift(failed);
      return failed;
    }

    try {
      const response = await fetch(validated.url.toString(), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-ZeroGate-Schema': 'zerogate.siem.v1',
        },
        body: JSON.stringify(bundle),
        signal: AbortSignal.timeout(5000),
      });
      const delivery: SiemWebhookDelivery = {
        id: `siem_${crypto.randomBytes(4).toString('hex')}`,
        targetUrl: validated.url.toString(),
        eventCount,
        status: response.ok ? 'delivered' : 'failed',
        httpStatus: response.status,
        message: response.ok
          ? `SIEM webhook accepted ${eventCount} records (HTTP ${response.status}).`
          : `SIEM webhook returned HTTP ${response.status}.`,
        dispatchedAt: now,
      };
      this.siemDeliveries.unshift(delivery);
      this.recordAudit(
        params.adminUser.id,
        params.adminUser.email,
        'SIEM_WEBHOOK_DISPATCHED',
        response.ok ? 'allow' : 'deny',
        delivery.message,
        params.ipAddress,
        now,
      );
      return delivery;
    } catch (err) {
      const failed: SiemWebhookDelivery = {
        id: `siem_${crypto.randomBytes(4).toString('hex')}`,
        targetUrl: validated.url.toString(),
        eventCount,
        status: 'failed',
        message: err instanceof Error ? `Webhook delivery error: ${err.message}` : 'Webhook delivery failed.',
        dispatchedAt: now,
      };
      this.siemDeliveries.unshift(failed);
      this.recordAudit(
        params.adminUser.id,
        params.adminUser.email,
        'SIEM_WEBHOOK_FAILED',
        'deny',
        failed.message,
        params.ipAddress,
        now,
      );
      return failed;
    }
  }

  public getAttackSimulatorTargetOptions(): Array<{
    email: string;
    displayName: string;
    role: UserRole;
    department: string;
  }> {
    return Array.from(this.usersById.values())
      .filter((u) => u.role !== 'admin')
      .map((u) => ({
        email: u.email,
        displayName: u.displayName,
        role: u.role,
        department: u.department,
      }));
  }

  private resolveSimulationTargetUser(targetEmail?: string): StoredUser {
    const normalized = (targetEmail || 'elena.employee@zerogate.io').trim().toLowerCase();
    const uid = this.userIdByEmail.get(normalized) || 'demo_emp_01';
    return this.usersById.get(uid) || this.usersById.get('demo_emp_01')!;
  }

  private getDefaultBaselineContext(user: StoredUser): AccessContext {
    return {
      ipAddress: user.id === 'demo_cont_01' ? '10.0.0.22' : '10.0.0.15',
      country: 'US',
      city: user.id === 'demo_cont_01' ? 'Austin' : 'Seattle',
      hourUtc: 14,
      isNewLocation: false,
      isTorOrVpn: false,
    };
  }

  public getAttackSimulatorTargetState(
    targetEmail?: string,
    nowMs = Date.now(),
  ): AttackSimulatorTargetSnapshot {
    const targetUser = this.resolveSimulationTargetUser(targetEmail);
    const devices = this.getUserDevices(targetUser.id);
    const primaryDevice = devices[0] || null;

    const userSessions = Array.from(this.sessionsById.values())
      .filter((s) => s.userId === targetUser.id)
      .sort((a, b) => b.lastActivityAt - a.lastActivityAt);
    const activeSession =
      userSessions.find((s) => s.status === 'active') || userSessions[0] || null;

    const activeContext =
      this.lastSimulatedContextByUserId.get(targetUser.id) ||
      this.getDefaultBaselineContext(targetUser);

    const syntheticSession: ZeroGateSession = activeSession || {
      id: 'sim_preview_ses',
      userId: targetUser.id,
      userEmail: targetUser.email,
      userRole: targetUser.role,
      authMethods: ['password', 'totp'],
      issuedAt: nowMs - 60_000,
      lastActivityAt: nowMs,
      idleTimeoutMs: DEFAULT_IDLE_TIMEOUT_MS,
      absoluteExpiresAt: nowMs + DEFAULT_ABSOLUTE_TIMEOUT_MS,
      ipAddress: activeContext.ipAddress,
      userAgent: 'Platform Endpoint Browser',
      status: 'active',
      lastRiskScore: 0,
    };

    const pubUser = this.toPublicUser(targetUser);
    const appDefs: Array<{ id: InternalAppId; name: string }> = [
      { id: 'hr', name: 'Workforce HR Portal' },
      { id: 'finance', name: 'Finance Treasury & Ledger' },
      { id: 'devops', name: 'DevOps Production Cluster' },
    ];

    const pepVerdicts: AttackSimulatorAppVerdict[] = appDefs.map((appDef) => {
      const catalogApp = this.appCatalog.get(appDef.id);
      const policy =
        (catalogApp ? this.policiesById.get(catalogApp.policyId) : undefined) ||
        this.policiesById.get('pol_global_baseline')!;
      const grant = this.getEffectiveUserGrantExpiry(targetUser, appDef.id, nowMs);
      const evalRes = evaluateZeroTrustPolicy({
        user: pubUser,
        session: syntheticSession,
        device: primaryDevice,
        context: activeContext,
        policy,
        hasApprovedAppGrant: grant.hasExplicitGrant,
        nowMs,
      });

      if (targetUser.lockedUntil && nowMs < targetUser.lockedUntil) {
        return {
          appId: appDef.id,
          appName: appDef.name,
          decision: 'deny',
          riskScore: Math.max(evalRes.riskScore, 90),
          reason: `Account locked out after ${targetUser.failedLoginAttempts} failed logins (${Math.ceil((targetUser.lockedUntil - nowMs) / 1000)}s left).`,
        };
      }

      if (!grant.authorized) {
        return {
          appId: appDef.id,
          appName: appDef.name,
          decision: 'deny',
          riskScore: evalRes.riskScore,
          reason: 'Concealed by Software-Defined Perimeter (no app grant).',
        };
      }

      return {
        appId: appDef.id,
        appName: appDef.name,
        decision: evalRes.decision,
        riskScore: evalRes.riskScore,
        reason: evalRes.reasons[0] || 'Policy conditions satisfied.',
      };
    });

    const recentAlerts = this.threatAlerts
      .filter((a) => a.userId === targetUser.id || a.userEmail === targetUser.email)
      .slice(0, 20)
      .map((a) => ({ ...a }));

    const recentAudits = this.auditLogs
      .filter((e) => e.userId === targetUser.id || e.userEmail === targetUser.email || e.detail.includes(targetUser.email))
      .slice(-20)
      .reverse();

    return {
      user: pubUser,
      device: primaryDevice ? { ...primaryDevice, posture: { ...primaryDevice.posture } } : null,
      activeSession: activeSession ? { ...activeSession } : null,
      lastGeo: this.lastGeoByUserId.get(targetUser.id) || { country: 'US', seenAt: nowMs },
      activeContext: { ...activeContext },
      pepVerdicts,
      recentAlerts,
      recentAudits,
    };
  }

  public resetAttackSimulatorTarget(params: {
    targetEmail?: string;
    adminUser: StoredUser;
    ipAddress: string;
    nowMs?: number;
  }): AttackSimulatorTargetSnapshot {
    const now = params.nowMs ?? Date.now();
    const targetUser = this.resolveSimulationTargetUser(params.targetEmail);

    targetUser.failedLoginAttempts = 0;
    targetUser.lockedUntil = null;
    this.lastGeoByUserId.set(targetUser.id, { country: 'US', seenAt: now - 3600_000 });
    this.lastSimulatedContextByUserId.delete(targetUser.id);

    const devices = this.getUserDevices(targetUser.id);
    const primaryDevice = devices[0];
    if (primaryDevice) {
      const baselinePosture: Partial<DevicePosture> =
        targetUser.id === 'demo_cont_01'
          ? {
              diskEncrypted: true,
              antivirusActive: true,
              antivirusUpdated: false,
              patchLevel: 'behind_30d',
              firewallEnabled: true,
              screenLockEnabled: true,
              managedDevice: false,
            }
          : {
              diskEncrypted: true,
              antivirusActive: true,
              antivirusUpdated: true,
              patchLevel: 'current',
              firewallEnabled: true,
              screenLockEnabled: true,
              managedDevice: true,
            };

      this.updateDevicePosture({
        deviceId: primaryDevice.id,
        actorUser: params.adminUser,
        posturePatch: baselinePosture,
        ipAddress: params.ipAddress,
        nowMs: now,
      });
    }

    const activeSes = Array.from(this.sessionsById.values()).find(
      (s) => s.userId === targetUser.id && s.status === 'active',
    );
    if (activeSes) {
      activeSes.lastRiskScore = 0;
      activeSes.stepUpRequired = false;
      activeSes.ipAddress = this.getDefaultBaselineContext(targetUser).ipAddress;
    } else {
      const baselineCtx = this.getDefaultBaselineContext(targetUser);
      this.issueSession(
        targetUser,
        ['password', 'totp'],
        baselineCtx.ipAddress,
        targetUser.id === 'demo_cont_01' ? 'Audit Partner Edge Browser' : 'Platform ThinkPad Browser',
        now,
      );
    }

    this.recordAudit(
      params.adminUser.id,
      params.adminUser.email,
      'ATTACK_SIMULATOR_TARGET_RESET',
      'allow',
      `Restored baseline posture, cleared failed login lockouts, and refreshed clean session for ${targetUser.email}.`,
      params.ipAddress,
      now,
    );

    return this.getAttackSimulatorTargetState(targetUser.email, now);
  }

  public runAttackSimulation(params: {
    scenario: AttackScenarioType;
    targetEmail?: string;
    devicePatch?: Partial<DevicePosture>;
    travelConfig?: Partial<AttackTravelConfig>;
    adminUser: StoredUser;
    ipAddress: string;
    nowMs?: number;
  }): AttackSimulationResult {
    const now = params.nowMs ?? Date.now();
    const targetUser = this.resolveSimulationTargetUser(params.targetEmail);
    const beforeAlertCount = this.threatAlerts.length;

    const userSessions = Array.from(this.sessionsById.values())
      .filter((s) => s.userId === targetUser.id)
      .sort((a, b) => b.lastActivityAt - a.lastActivityAt);
    let targetSession = userSessions.find((s) => s.status === 'active') || userSessions[0];
    const needsSessionForEval =
      params.scenario === 'risky_device' ||
      params.scenario === 'impossible_travel' ||
      params.scenario === 'full_chain';
    if (!targetSession && needsSessionForEval) {
      const baselineCtx = this.getDefaultBaselineContext(targetUser);
      targetSession = this.issueSession(
        targetUser,
        ['password', 'totp'],
        baselineCtx.ipAddress,
        targetUser.id === 'demo_cont_01' ? 'Audit Partner Edge Browser' : 'Platform ThinkPad Browser',
        now - 120_000,
      ).session;
    }

    const devices = this.getUserDevices(targetUser.id);
    const primaryDevice = devices[0];
    let resultingDecision: 'allow' | 'require_mfa' | 'deny' | undefined;
    let resultingRiskScore: number | undefined;
    let sessionRevoked = false;

    const runRiskyDevice = () => {
      const patch: Partial<DevicePosture> = {
        diskEncrypted: params.devicePatch?.diskEncrypted ?? false,
        antivirusActive: params.devicePatch?.antivirusActive ?? false,
        antivirusUpdated: params.devicePatch?.antivirusUpdated ?? false,
        patchLevel: params.devicePatch?.patchLevel ?? 'critical_outdated',
        ...(typeof params.devicePatch?.managedDevice === 'boolean'
          ? { managedDevice: params.devicePatch.managedDevice }
          : {}),
        ...(typeof params.devicePatch?.firewallEnabled === 'boolean'
          ? { firewallEnabled: params.devicePatch.firewallEnabled }
          : {}),
      };

      if (primaryDevice) {
        this.updateDevicePosture({
          deviceId: primaryDevice.id,
          actorUser: params.adminUser,
          posturePatch: patch,
          ipAddress: '10.0.0.15',
          nowMs: now,
        });
      }
      const ctx =
        this.lastSimulatedContextByUserId.get(targetUser.id) ||
        this.getDefaultBaselineContext(targetUser);
      this.lastSimulatedContextByUserId.set(targetUser.id, ctx);

      const ev = this.evaluatePolicyEnforcementPoint({
        session: targetSession!,
        user: targetUser,
        deviceId: primaryDevice?.id,
        scope: 'hr',
        context: ctx,
        autoRevokeOnDeny: true,
        nowMs: now,
      });
      resultingDecision = ev.decision;
      resultingRiskScore = ev.riskScore;
      sessionRevoked = sessionRevoked || ev.revokedSession;
    };

    const runImpossibleTravel = () => {
      const fromCountry = (params.travelConfig?.fromCountry || 'US').toUpperCase().slice(0, 4);
      const toCountry = (params.travelConfig?.toCountry || 'RU').toUpperCase().slice(0, 4);
      this.lastGeoByUserId.set(targetUser.id, { country: fromCountry, seenAt: now - 5 * 60_000 });
      const ctx: AccessContext = {
        ipAddress: params.travelConfig?.ipAddress || '185.220.101.99',
        country: toCountry,
        city: params.travelConfig?.city || 'Moscow',
        hourUtc:
          typeof params.travelConfig?.hourUtc === 'number'
            ? Math.max(0, Math.min(23, Math.floor(params.travelConfig.hourUtc)))
            : 3,
        isNewLocation: true,
        isTorOrVpn: params.travelConfig?.isTorOrVpn ?? true,
      };
      this.lastSimulatedContextByUserId.set(targetUser.id, ctx);
      this.evaluateSimulatedFirewall(ctx);
      const ev = this.evaluatePolicyEnforcementPoint({
        session: targetSession!,
        user: targetUser,
        deviceId: primaryDevice?.id,
        scope: 'finance',
        context: ctx,
        autoRevokeOnDeny: true,
        nowMs: now,
      });
      resultingDecision = ev.decision;
      resultingRiskScore = Math.max(resultingRiskScore ?? 0, ev.riskScore);
      sessionRevoked = sessionRevoked || ev.revokedSession;
    };

    const runBruteForceAttempt = () => {
      const attemptNum = targetUser.failedLoginAttempts + 1;
      this.loginWithPassword({
        email: targetUser.email,
        password: `InvalidAttackAttempt#${attemptNum}`,
        ipAddress: '198.51.100.77',
        userAgent: 'Hydra-Sim/1.0',
        nowMs: now,
      });
      if (targetUser.lockedUntil && now < targetUser.lockedUntil) {
        resultingDecision = 'deny';
        resultingRiskScore = Math.max(resultingRiskScore ?? 0, 90);
      }
    };

    const runBruteForce = () => {
      for (let i = 0; i < MAX_FAILED_ATTEMPTS; i++) {
        this.loginWithPassword({
          email: targetUser.email,
          password: `InvalidAttackAttempt#${i}`,
          ipAddress: '198.51.100.77',
          userAgent: 'Hydra-Sim/1.0',
          nowMs: now + i * 250,
        });
      }
      resultingDecision = 'deny';
      resultingRiskScore = Math.max(resultingRiskScore ?? 0, 90);
    };

    const runDlpExfil = () => {
      this.inspectTrafficPayload({
        user: targetUser,
        payload: 'Exporting SSN 123-45-6789 and backup key AKIAIOSFODNN7EXAMPLE to external drop',
        source: 'Simulated Proxy Egress Stream',
        ipAddress: '185.220.101.99',
        nowMs: now,
      });
      resultingDecision = resultingDecision || 'deny';
      resultingRiskScore = Math.max(resultingRiskScore ?? 0, 78);
    };

    if (params.scenario === 'risky_device') {
      runRiskyDevice();
    } else if (params.scenario === 'impossible_travel') {
      runImpossibleTravel();
    } else if (params.scenario === 'brute_force_attempt') {
      runBruteForceAttempt();
    } else if (params.scenario === 'brute_force') {
      runBruteForce();
    } else if (params.scenario === 'dlp_exfiltration') {
      runDlpExfil();
    } else {
      runRiskyDevice();
      runImpossibleTravel();
      runBruteForce();
      runDlpExfil();
    }

    const newCount = Math.max(0, this.threatAlerts.length - beforeAlertCount);
    const alertsTriggered = this.threatAlerts.slice(0, newCount);

    this.recordAudit(
      params.adminUser.id,
      params.adminUser.email,
      'ATTACK_SIMULATOR_EXECUTED',
      'challenge',
      `Attack Simulator ran "${params.scenario}" targeting ${targetUser.email} (${alertsTriggered.length} alert(s) triggered).`,
      params.ipAddress,
      now,
    );

    const targetSnapshot = this.getAttackSimulatorTargetState(targetUser.email, now);

    return {
      scenario: params.scenario,
      targetEmail: targetUser.email,
      summary:
        params.scenario === 'brute_force_attempt'
          ? `Injected failed login attempt ${targetUser.failedLoginAttempts}/${MAX_FAILED_ATTEMPTS} against ${targetUser.email}${targetUser.lockedUntil ? ' — account LOCKED for 60s' : ''}.`
          : `Simulated "${params.scenario}" against ${targetUser.email}: ${alertsTriggered.length} alert(s) raised${sessionRevoked ? ', active session dynamically revoked' : ''}.`,
      alertsTriggered,
      resultingDecision,
      resultingRiskScore,
      sessionRevoked,
      targetSnapshot,
    };
  }

  // Phase 5: Live Events, Durable Snapshot Persistence & AI Triage Context

  private emitLiveEvent(event: Omit<ZeroGateLiveEvent, 'id'>) {
    const fullEvent: ZeroGateLiveEvent = {
      ...event,
      id: `live_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    };
    this.liveEvents.unshift(fullEvent);
    if (this.liveEvents.length > 120) {
      this.liveEvents.length = 120;
    }
    for (const listener of this.eventListeners) {
      try {
        listener(fullEvent);
      } catch {
        // Isolate subscriber errors from core store execution
      }
    }
  }

  public subscribeEvents(listener: (event: ZeroGateLiveEvent) => void): () => void {
    this.eventListeners.add(listener);
    return () => {
      this.eventListeners.delete(listener);
    };
  }

  public getRecentLiveEvents(userId: string, isAdmin: boolean, limitCount = 40): ZeroGateLiveEvent[] {
    const filtered = isAdmin
      ? this.liveEvents
      : this.liveEvents.filter((e) => !e.userId || e.userId === userId || e.userId === 'system');
    return filtered.slice(0, limitCount);
  }

  public getPersistenceStatus(): PersistenceStatus {
    return {
      durableStoreEnabled: Boolean(this.persistenceFilePath),
      lastSavedAt: this.lastSavedAt,
      totalPersistedAudits: this.auditLogs.length,
      totalPersistedAlerts: this.threatAlerts.length,
    };
  }

  public getAiTriageContext(alertId?: string) {
    const selectedAlert = alertId ? this.threatAlerts.find((a) => a.id === alertId) || null : null;
    const openAlerts = this.threatAlerts.filter((a) => a.status === 'open').slice(0, 12);
    const recentAudits = this.auditLogs.slice(-20).reverse();
    const untrustedDevices = Array.from(this.devicesById.values())
      .filter((d) => d.trustLevel !== 'trusted')
      .map((d) => ({
        id: d.id,
        name: d.name,
        userId: d.userId,
        postureScore: d.postureScore,
        trustLevel: d.trustLevel,
        findings: d.findings,
      }));
    const activeSessions = Array.from(this.sessionsById.values())
      .filter((s) => s.status === 'active')
      .map((s) => ({
        id: s.id,
        userEmail: s.userEmail,
        userRole: s.userRole,
        authMethods: s.authMethods,
        lastRiskScore: s.lastRiskScore ?? 0,
        stepUpRequired: Boolean(s.stepUpRequired),
      }));
    const policies = Array.from(this.policiesById.values()).map((p) => ({
      id: p.id,
      name: p.name,
      targetScope: p.targetScope,
      minPostureScore: p.minPostureScore,
      stepUpRiskThreshold: p.stepUpRiskThreshold,
      denyRiskThreshold: p.denyRiskThreshold,
      requireManagedDevice: p.requireManagedDevice,
      allowedCountries: p.allowedCountries,
      enabled: p.enabled,
    }));

    return {
      selectedAlert,
      openAlerts,
      recentAudits,
      untrustedDevices,
      activeSessions,
      policies,
      dlpBlockedCount: this.dlpBlockedCount,
      auditIntegrity: this.verifyAuditChain(),
    };
  }

  public resetAllToBaseline(adminUser: StoredUser, keepSessionId: string, ipAddress: string): PersistenceStatus {
    const preservedUser = this.usersById.get(adminUser.id);
    const preservedSession = this.sessionsById.get(keepSessionId);

    this.usersById.clear();
    this.userIdByEmail.clear();
    this.sessionsById.clear();
    this.pendingChallenges.clear();
    this.webauthnChallenges.clear();
    this.auditLogs = [];
    this.lastAuditHash = '0'.repeat(64);
    this.demoPasswords = {};
    this.devicesById.clear();
    this.policiesById.clear();
    this.lastEvaluationBySession.clear();
    this.appCatalog.clear();
    this.appGrantsByUser.clear();
    this.appRequestsById.clear();
    this.tunnelsBySessionId.clear();
    this.hrEmployees = [];
    this.hrPtoRequests = [];
    this.financeAccounts = [];
    this.financeWires = [];
    this.devopsClusters = [];
    this.devopsDeployments = [];
    this.threatAlerts = [];
    this.dnsBlockRules = [];
    this.firewallRules = [];
    this.siemDeliveries = [];
    this.userNotifications = [];
    this.lastGeoByUserId.clear();
    this.lastSimulatedContextByUserId.clear();
    this.dlpBlockedCount = 0;
    this.trustHistory = [];

    this.seedBaselineState();

    if (preservedUser && !this.usersById.has(preservedUser.id)) {
      this.usersById.set(preservedUser.id, preservedUser);
      this.userIdByEmail.set(preservedUser.email.toLowerCase(), preservedUser.id);
    }
    if (preservedSession) {
      this.sessionsById.set(preservedSession.id, preservedSession);
    }

    this.recordAudit(
      adminUser.id,
      adminUser.email,
      'BASELINE_STATE_RESET',
      'allow',
      `Admin ${adminUser.email} reset ZeroGate persistent baseline state.`,
      ipAddress,
    );
    this.persistNow();
    return this.getPersistenceStatus();
  }

  private schedulePersist() {
    if (!this.persistenceFilePath || this.suppressPersist) return;
    if (this.persistTimer) return;
    this.persistTimer = setTimeout(() => {
      this.persistTimer = null;
      this.persistNow();
    }, 80);
    this.persistTimer.unref?.();
  }

  public persistNow() {
    if (!this.persistenceFilePath || this.suppressPersist) return;
    try {
      const dir = path.dirname(this.persistenceFilePath);
      fs.mkdirSync(dir, { recursive: true });
      const snapshot = {
        version: 1,
        savedAt: Date.now(),
        signingSecret: this.signingSecret,
        users: Array.from(this.usersById.values()),
        sessions: Array.from(this.sessionsById.values()),
        auditLogs: this.auditLogs,
        lastAuditHash: this.lastAuditHash,
        demoPasswords: this.demoPasswords,
        devices: Array.from(this.devicesById.values()),
        policies: Array.from(this.policiesById.values()),
        appGrants: Array.from(this.appGrantsByUser.entries()).map(([uid, grants]) => [
          uid,
          Array.from(grants.entries()),
        ]),
        appRequests: Array.from(this.appRequestsById.values()),
        tunnels: Array.from(this.tunnelsBySessionId.entries()),
        hrEmployees: this.hrEmployees,
        hrPtoRequests: this.hrPtoRequests,
        financeAccounts: this.financeAccounts,
        financeWires: this.financeWires,
        devopsClusters: this.devopsClusters,
        devopsDeployments: this.devopsDeployments,
        threatAlerts: this.threatAlerts,
        dnsBlockRules: this.dnsBlockRules,
        firewallRules: this.firewallRules,
        siemDeliveries: this.siemDeliveries,
        userNotifications: this.userNotifications,
        lastGeoByUserId: Array.from(this.lastGeoByUserId.entries()),
        dlpBlockedCount: this.dlpBlockedCount,
        trustHistory: this.trustHistory,
      };
      const tmpFile = `${this.persistenceFilePath}.tmp`;
      fs.writeFileSync(tmpFile, JSON.stringify(snapshot), 'utf8');
      fs.renameSync(tmpFile, this.persistenceFilePath);
      this.lastSavedAt = snapshot.savedAt;
    } catch (err) {
      console.warn('ZeroGate snapshot persist failed:', err instanceof Error ? err.message : err);
    }
  }

  private tryLoadSnapshot(filePath: string): Record<string, unknown> | null {
    try {
      if (!fs.existsSync(filePath)) return null;
      const raw = fs.readFileSync(filePath, 'utf8');
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (!parsed || parsed.version !== 1 || !Array.isArray(parsed.users)) {
        return null;
      }
      return parsed;
    } catch {
      return null;
    }
  }

  private hydrateFromSnapshot(snapshot: Record<string, unknown>) {
    this.suppressPersist = true;
    try {
      this.seedPortalAppsAndDemoData();
      const users = (snapshot.users as StoredUser[]) || [];
      for (const u of users) {
        this.usersById.set(u.id, u);
        this.userIdByEmail.set(u.email.toLowerCase(), u.id);
      }
      const sessions = (snapshot.sessions as ZeroGateSession[]) || [];
      for (const s of sessions) {
        this.sessionsById.set(s.id, s);
      }
      this.auditLogs = Array.isArray(snapshot.auditLogs) ? (snapshot.auditLogs as AuditEventRecord[]) : [];
      this.lastAuditHash =
        typeof snapshot.lastAuditHash === 'string' ? snapshot.lastAuditHash : '0'.repeat(64);
      this.demoPasswords =
        snapshot.demoPasswords && typeof snapshot.demoPasswords === 'object'
          ? (snapshot.demoPasswords as Record<string, string>)
          : {};
      const devices = (snapshot.devices as RegisteredDevice[]) || [];
      for (const d of devices) {
        this.devicesById.set(d.id, d);
      }
      const policies = (snapshot.policies as ZeroTrustPolicy[]) || [];
      for (const p of policies) {
        this.policiesById.set(p.id, p);
      }
      if (Array.isArray(snapshot.appGrants)) {
        for (const [uid, entries] of snapshot.appGrants as Array<[string, Array<[InternalAppId, number | null]>]>) {
          this.appGrantsByUser.set(uid, new Map(entries));
        }
      }
      const requests = (snapshot.appRequests as AppAccessRequest[]) || [];
      for (const r of requests) {
        this.appRequestsById.set(r.id, r);
      }
      if (Array.isArray(snapshot.tunnels)) {
        for (const [sid, t] of snapshot.tunnels as Array<[string, SecureTunnelState]>) {
          this.tunnelsBySessionId.set(sid, t);
        }
      }
      if (Array.isArray(snapshot.hrEmployees)) this.hrEmployees = snapshot.hrEmployees as HrEmployeeRecord[];
      if (Array.isArray(snapshot.hrPtoRequests)) this.hrPtoRequests = snapshot.hrPtoRequests as HrPtoRequest[];
      if (Array.isArray(snapshot.financeAccounts)) this.financeAccounts = snapshot.financeAccounts as FinanceAccountRecord[];
      if (Array.isArray(snapshot.financeWires)) this.financeWires = snapshot.financeWires as FinanceWireItem[];
      if (Array.isArray(snapshot.devopsClusters)) this.devopsClusters = snapshot.devopsClusters as DevOpsClusterRecord[];
      if (Array.isArray(snapshot.devopsDeployments)) this.devopsDeployments = snapshot.devopsDeployments as DevOpsDeploymentRecord[];
      this.threatAlerts = Array.isArray(snapshot.threatAlerts) ? (snapshot.threatAlerts as ThreatAlert[]) : [];
      this.dnsBlockRules = Array.isArray(snapshot.dnsBlockRules) ? (snapshot.dnsBlockRules as DnsBlockRule[]) : [];
      this.firewallRules = Array.isArray(snapshot.firewallRules) ? (snapshot.firewallRules as FirewallRule[]) : [];
      this.siemDeliveries = Array.isArray(snapshot.siemDeliveries) ? (snapshot.siemDeliveries as SiemWebhookDelivery[]) : [];
      this.userNotifications = Array.isArray(snapshot.userNotifications)
        ? (snapshot.userNotifications as UserSecurityNotification[])
        : [];
      if (Array.isArray(snapshot.lastGeoByUserId)) {
        for (const [uid, geo] of snapshot.lastGeoByUserId as Array<[string, { country: string; seenAt: number }]>) {
          this.lastGeoByUserId.set(uid, geo);
        }
      }
      this.dlpBlockedCount = typeof snapshot.dlpBlockedCount === 'number' ? snapshot.dlpBlockedCount : 0;
      this.trustHistory = Array.isArray(snapshot.trustHistory)
        ? (snapshot.trustHistory as TrustTrendPoint[])
        : [];
      if (this.trustHistory.length === 0) {
        this.seedTrustHistoryBaseline(Date.now());
      }
      this.lastSavedAt = typeof snapshot.savedAt === 'number' ? snapshot.savedAt : Date.now();
    } finally {
      this.suppressPersist = false;
    }
  }
}


