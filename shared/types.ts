export type UserRole = 'admin' | 'employee' | 'contractor';

export type ApprovalStatus = 'pending' | 'approved' | 'rejected';

export type AuthMethod =
  | 'password'
  | 'google_sso'
  | 'totp'
  | 'webauthn'
  | 'webauthn_simulated'
  | 'mtls_cert_simulated';

export interface SimulatedClientCert {
  serialNumber: string;
  subjectCn: string;
  issuerCn: string;
  fingerprintSha256: string;
  issuedAt: number;
  expiresAt: number;
  revoked: boolean;
}

export interface WebAuthnCredentialRecord {
  id: string;
  label: string;
  publicKeyB64: string;
  counter: number;
  createdAt: number;
  simulated: boolean;
}

export interface PublicUser {
  id: string;
  email: string;
  displayName: string;
  role: UserRole;
  department: string;
  emailVerified: boolean;
  approvalStatus: ApprovalStatus;
  mfaEnrolled: boolean;
  isDemoAccount: boolean;
  authProvider: 'local' | 'google';
  webauthnCredentials: Array<{
    id: string;
    label: string;
    createdAt: number;
    simulated: boolean;
  }>;
  clientCerts: SimulatedClientCert[];
  failedLoginAttempts: number;
  lockedUntil: number | null;
  createdAt: number;
}

export interface ZeroGateSession {
  id: string;
  userId: string;
  userEmail: string;
  userRole: UserRole;
  authMethods: AuthMethod[];
  issuedAt: number;
  lastActivityAt: number;
  idleTimeoutMs: number;
  absoluteExpiresAt: number;
  ipAddress: string;
  userAgent: string;
  status: 'active' | 'revoked' | 'expired';
  revokeReason?: string;
  lastRiskScore?: number;
  stepUpRequired?: boolean;
}

export interface AuditEventRecord {
  id: string;
  seq: number;
  timestamp: number;
  userId: string;
  userEmail: string;
  action: string;
  outcome: 'allow' | 'deny' | 'challenge';
  detail: string;
  ipAddress: string;
  prevHash: string;
  hash: string;
}

export interface DemoAccountInfo {
  email: string;
  displayName: string;
  role: UserRole;
  department: string;
  passwordHint: string;
}

export interface AuthChallengeResponse {
  status: 'mfa_required' | 'email_verification_required' | 'admin_approval_pending' | 'authenticated';
  challengeToken?: string;
  availableMethods?: AuthMethod[];
  mfaEnrolled?: boolean;
  isDemoAccount?: boolean;
  verificationTokenPreview?: string;
  message: string;
  token?: string;
  session?: ZeroGateSession;
  user?: PublicUser;
}

export interface TotpSetupResponse {
  secret: string;
  otpauthUri: string;
  qrDataUrl: string;
}

// Phase 2: Devices, Posture, Endpoint Agent, Context, Policy Engine, Risk Engine & PEP

export type PatchLevel = 'current' | 'behind_30d' | 'critical_outdated';

export interface DevicePosture {
  os: string;
  osVersion: string;
  browser: string;
  browserVersion: string;
  diskEncrypted: boolean;
  antivirusActive: boolean;
  antivirusUpdated: boolean;
  patchLevel: PatchLevel;
  firewallEnabled: boolean;
  screenLockEnabled: boolean;
  managedDevice: boolean;
}

export interface RegisteredDevice {
  id: string;
  userId: string;
  name: string;
  fingerprint: string;
  posture: DevicePosture;
  postureScore: number;
  trustLevel: 'trusted' | 'conditional' | 'untrusted';
  findings: string[];
  simulatedAgentActive: boolean;
  registeredAt: number;
  lastCheckedAt: number;
}

export interface AccessContext {
  ipAddress: string;
  country: string;
  city: string;
  hourUtc: number;
  isNewLocation: boolean;
  isTorOrVpn: boolean;
}

export type PolicyScope = 'global' | 'hr' | 'finance' | 'devops';

export interface ZeroTrustPolicy {
  id: string;
  name: string;
  description: string;
  targetScope: PolicyScope;
  allowedRoles: UserRole[];
  requireManagedDevice: boolean;
  minPostureScore: number;
  requireDiskEncryption: boolean;
  requireAntivirus: boolean;
  allowedCountries: string[];
  businessHoursOnly: boolean;
  stepUpRiskThreshold: number;
  denyRiskThreshold: number;
  enabled: boolean;
  updatedAt: number;
}

export interface RiskFactor {
  signal: string;
  points: number;
  severity: 'low' | 'medium' | 'high';
  detail: string;
}

export interface PolicyEvaluationResult {
  decision: 'allow' | 'require_mfa' | 'deny';
  riskScore: number;
  postureScore: number;
  trustLevel: 'trusted' | 'conditional' | 'untrusted';
  matchedPolicyId: string;
  matchedPolicyName: string;
  reasons: string[];
  riskFactors: RiskFactor[];
  evaluatedAt: number;
  revokedSession: boolean;
  stepUpTriggered: boolean;
}

// Phase 3: App Portal, Access Requests, SDP, Micro-segmentation, ZTNA Proxy & Simulated Tunnel

export type InternalAppId = 'hr' | 'finance' | 'devops';

export interface InternalAppDescriptor {
  id: InternalAppId;
  name: string;
  subtitle: string;
  category: string;
  policyId: string;
  connectorId: string;
  connectorHost: string;
  tunnelProtocol: string;
  dataClassification: 'Confidential' | 'Restricted' | 'Critical Infrastructure';
  minPostureScore: number;
  grantExpiresAt: number | null;
}

export interface SecureTunnelState {
  connected: boolean;
  tunnelId: string | null;
  protocol: string;
  cipherSuite: string;
  gatewayRegion: string;
  clientVirtualIp: string;
  connectorOnline: boolean;
  establishedAt: number | null;
  lastHandshakeAt: number | null;
  bytesTx: number;
  bytesRx: number;
}

export interface AppAccessRequest {
  id: string;
  userId: string;
  userEmail: string;
  userDisplayName: string;
  userRole: UserRole;
  appId: InternalAppId;
  appName: string;
  justification: string;
  durationHours: number;
  status: 'pending' | 'approved' | 'rejected';
  decidedBy?: string;
  decisionNote?: string;
  expiresAt?: number;
  createdAt: number;
  decidedAt?: number;
}

export interface ProxyMetadata {
  requestId: string;
  gatewayNode: string;
  connectorId: string;
  upstreamTarget: string;
  tlsMode: string;
  tunnelEncrypted: boolean;
  latencyMs: number;
  pepDecision: PolicyEvaluationResult;
}

export interface HrEmployeeRecord {
  id: string;
  name: string;
  title: string;
  department: string;
  location: string;
  clearance: string;
}

export interface HrPtoRequest {
  id: string;
  employeeName: string;
  dates: string;
  days: number;
  status: 'pending' | 'approved' | 'declined';
}

export interface FinanceAccountRecord {
  id: string;
  name: string;
  maskedIban: string;
  balanceUsd: number;
  status: 'active' | 'audit_hold';
}

export interface FinanceWireItem {
  id: string;
  beneficiary: string;
  amountUsd: number;
  reference: string;
  status: 'pending_release' | 'released';
}

export interface DevOpsClusterRecord {
  id: string;
  name: string;
  region: string;
  nodes: number;
  cpuPercent: number;
  status: 'healthy' | 'degraded';
}

export interface DevOpsDeploymentRecord {
  id: string;
  service: string;
  version: string;
  environment: 'production' | 'staging';
  keyRotationAgeDays: number;
  canaryEnabled: boolean;
}

export interface ProxiedAppResponse {
  app: InternalAppDescriptor;
  proxyMeta: ProxyMetadata;
  tunnel: SecureTunnelState;
  hrData?: {
    employees: HrEmployeeRecord[];
    ptoRequests: HrPtoRequest[];
    nextPayrollDate: string;
  };
  financeData?: {
    accounts: FinanceAccountRecord[];
    wires: FinanceWireItem[];
    quarterStatus: string;
  };
  devopsData?: {
    clusters: DevOpsClusterRecord[];
    deployments: DevOpsDeploymentRecord[];
  };
}

// Phase 4: Security Operations, Threat Detection, DLP, DNS/Firewall (SIMULATED), SIEM & Notifications

export type ThreatSeverity = 'low' | 'medium' | 'high' | 'critical';

export type ThreatCategory =
  | 'brute_force'
  | 'impossible_travel'
  | 'unusual_access'
  | 'dlp_violation'
  | 'dns_blocked'
  | 'firewall_blocked'
  | 'posture_compromise';

export interface ThreatAlert {
  id: string;
  category: ThreatCategory;
  severity: ThreatSeverity;
  title: string;
  detail: string;
  userId?: string;
  userEmail?: string;
  ipAddress: string;
  riskScore?: number;
  status: 'open' | 'acknowledged' | 'resolved';
  detectedAt: number;
  resolvedAt?: number;
  resolvedBy?: string;
}

export interface DnsBlockRule {
  id: string;
  domain: string;
  category: 'c2' | 'phishing' | 'exfiltration' | 'anonymizer';
  enabled: boolean;
  hits: number;
  createdAt: number;
}

export interface FirewallRule {
  id: string;
  name: string;
  sourceCidr: string;
  destinationPort: string;
  protocol: 'TCP' | 'UDP' | 'ANY';
  action: 'allow' | 'deny';
  condition: string;
  enabled: boolean;
  hits: number;
}

export interface DlpFinding {
  patternName: string;
  severity: ThreatSeverity;
  matchCount: number;
  maskedSample: string;
}

export interface DlpInspectionResult {
  clean: boolean;
  findings: DlpFinding[];
  inspectedAt: number;
  payloadLength: number;
}

export interface SiemWebhookDelivery {
  id: string;
  targetUrl: string;
  eventCount: number;
  status: 'delivered' | 'simulated' | 'failed';
  httpStatus?: number;
  message: string;
  dispatchedAt: number;
}

export interface UserSecurityNotification {
  id: string;
  userId: string;
  severity: ThreatSeverity;
  category: ThreatCategory | 'session' | 'policy';
  title: string;
  message: string;
  timestamp: number;
  read: boolean;
}

export interface AdminFleetSummary {
  totalUsers: number;
  pendingUsers: number;
  totalDevices: number;
  untrustedDevices: number;
  activeSessions: number;
  pendingAppRequests: number;
  openAlerts: number;
  averageRiskScore: number;
}

export interface SecOpsOverviewResponse {
  alerts: ThreatAlert[];
  dnsRules: DnsBlockRule[];
  firewallRules: FirewallRule[];
  liveSessions: ZeroGateSession[];
  siemDeliveries: SiemWebhookDelivery[];
  dlpBlockedCount: number;
  fleetSummary: AdminFleetSummary;
  userNotifications: UserSecurityNotification[];
}

export type AttackScenarioType =
  | 'risky_device'
  | 'impossible_travel'
  | 'brute_force'
  | 'brute_force_attempt'
  | 'dlp_exfiltration'
  | 'full_chain';

export interface AttackTravelConfig {
  fromCountry: string;
  toCountry: string;
  city: string;
  ipAddress: string;
  isTorOrVpn: boolean;
  hourUtc: number;
}

export interface AttackSimulatorAppVerdict {
  appId: InternalAppId;
  appName: string;
  decision: 'allow' | 'require_mfa' | 'deny';
  riskScore: number;
  reason: string;
}

export interface AttackSimulatorTargetSnapshot {
  user: PublicUser;
  device: RegisteredDevice | null;
  activeSession: ZeroGateSession | null;
  lastGeo: { country: string; seenAt: number } | null;
  activeContext: AccessContext;
  pepVerdicts: AttackSimulatorAppVerdict[];
  recentAlerts: ThreatAlert[];
  recentAudits: AuditEventRecord[];
}

export interface AttackSimulationResult {
  scenario: AttackScenarioType;
  targetEmail: string;
  summary: string;
  alertsTriggered: ThreatAlert[];
  resultingDecision?: 'allow' | 'require_mfa' | 'deny';
  resultingRiskScore?: number;
  sessionRevoked?: boolean;
  targetSnapshot?: AttackSimulatorTargetSnapshot;
}

// Phase 5: Live Event Stream, Durable Persistence & AI SecOps Copilot

export type LiveEventType =
  | 'connected'
  | 'audit'
  | 'alert'
  | 'session_revoked'
  | 'policy_updated'
  | 'posture_updated'
  | 'access_request'
  | 'tunnel_updated';

export interface ZeroGateLiveEvent {
  id: string;
  type: LiveEventType;
  timestamp: number;
  userId?: string;
  sessionId?: string;
  severity?: ThreatSeverity;
  outcome?: 'allow' | 'deny' | 'challenge';
  title: string;
  detail: string;
  action?: string;
  riskScore?: number;
}

export interface PersistenceStatus {
  durableStoreEnabled: boolean;
  lastSavedAt: number | null;
  totalPersistedAudits: number;
  totalPersistedAlerts: number;
}

export interface AiTriageAction {
  priority: 'immediate' | 'short_term' | 'hardening';
  action: string;
  targetType: 'session' | 'policy' | 'device' | 'dns' | 'firewall';
  rationale: string;
}

export interface AiTriageBrief {
  model: string;
  generatedAt: number;
  alertId?: string;
  executiveSummary: string;
  severityAssessment: ThreatSeverity;
  attackVector: string;
  impactedAssets: string[];
  recommendedActions: AiTriageAction[];
  policyTuningTip: string;
}

export interface AiPolicyDraftResult {
  model: string;
  generatedAt: number;
  summary: string;
  targetScope: PolicyScope;
  patch: {
    allowedRoles: UserRole[];
    requireManagedDevice: boolean;
    minPostureScore: number;
    requireDiskEncryption: boolean;
    requireAntivirus: boolean;
    allowedCountries: string[];
    businessHoursOnly: boolean;
    stepUpRiskThreshold: number;
    denyRiskThreshold: number;
  };
  warnings: string[];
}

// Phase 6: Analytics Dashboard — App Access Requests, Policy Violations & Trust Score Trends

export type AnalyticsTimeRange = '24h' | '7d' | '30d';

export interface TrustTrendPoint {
  id: string;
  timestamp: number;
  label: string;
  fleetTrustScore: number;
  postureAvg: number;
  riskAvg: number;
  eventSource: 'baseline' | 'posture' | 'pep' | 'proxy' | 'attack_sim';
  note?: string;
}

export interface AppAccessStatItem {
  appId: InternalAppId;
  appName: string;
  category: string;
  pendingCount: number;
  approvedCount: number;
  rejectedCount: number;
  proxiedAllows: number;
  proxiedDenies: number;
  totalActivity: number;
}

export interface PolicyViolationSeriesPoint {
  label: string;
  timestamp: number;
  postureDeficit: number;
  networkContext: number;
  rbacOrMfa: number;
  threatOrDlp: number;
  total: number;
}

export interface PolicyViolationCategoryItem {
  category: string;
  count: number;
  severity: ThreatSeverity;
  sharePercent: number;
}

export interface RecentViolationItem {
  id: string;
  timestamp: number;
  source: string;
  category: string;
  userEmail: string;
  detail: string;
  outcome: 'deny' | 'challenge';
}

export interface AnalyticsOverviewResponse {
  range: AnalyticsTimeRange;
  generatedAt: number;
  summary: {
    totalAppRequests: number;
    pendingRequests: number;
    approvalRatePercent: number;
    totalPolicyViolations: number;
    blockedRequests: number;
    currentTrustScore: number;
    trustScoreDelta: number;
    avgPostureScore: number;
  };
  trustTrend: TrustTrendPoint[];
  appAccessBreakdown: AppAccessStatItem[];
  recentAccessRequests: AppAccessRequest[];
  violationTrend: PolicyViolationSeriesPoint[];
  violationCategories: PolicyViolationCategoryItem[];
  recentViolations: RecentViolationItem[];
}


