import type {
  AccessContext,
  AiPolicyDraftResult,
  AiTriageBrief,
  AnalyticsOverviewResponse,
  AnalyticsTimeRange,
  AppAccessRequest,
  ApprovalStatus,
  AttackScenarioType,
  AttackSimulationResult,
  AttackSimulatorTargetSnapshot,
  AttackTravelConfig,
  AuditEventRecord,
  AuthChallengeResponse,
  DemoAccountInfo,
  DevicePosture,
  DlpInspectionResult,
  DnsBlockRule,
  FirewallRule,
  InternalAppDescriptor,
  InternalAppId,
  PersistenceStatus,
  PolicyEvaluationResult,
  PolicyScope,
  ProxiedAppResponse,
  PublicUser,
  RegisteredDevice,
  SecOpsOverviewResponse,
  SecureTunnelState,
  SiemWebhookDelivery,
  SimulatedClientCert,
  ThreatAlert,
  TotpSetupResponse,
  UserRole,
  ZeroGateLiveEvent,
  ZeroGateSession,
  ZeroTrustPolicy,
} from '../../shared/types';

export class ApiError extends Error {
  public readonly code: string;
  public readonly evaluation?: PolicyEvaluationResult;
  public readonly currentSession?: ZeroGateSession;

  constructor(
    message: string,
    code = '',
    evaluation?: PolicyEvaluationResult,
    currentSession?: ZeroGateSession,
  ) {
    super(message);
    this.code = code;
    this.evaluation = evaluation;
    this.currentSession = currentSession;
  }
}

// Held strictly in JS memory per Zero Trust & secure coding policy (never localStorage/sessionStorage)
let sessionTokenInMemory: string | null = null;
let onSessionInvalidated: ((reason: string) => void) | null = null;

export function setMemorySessionToken(token: string | null) {
  sessionTokenInMemory = token;
}

export function getMemorySessionToken(): string | null {
  return sessionTokenInMemory;
}

export function registerSessionInvalidationHandler(handler: (reason: string) => void) {
  onSessionInvalidated = handler;
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (sessionTokenInMemory) {
    headers.set('Authorization', `Bearer ${sessionTokenInMemory}`);
  }

  const res = await fetch(path, { ...init, headers });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;

  if (!res.ok) {
    const code = typeof data.error === 'string' ? data.error : '';
    const message = typeof data.message === 'string' ? data.message : `Request failed (${res.status})`;
    if (
      res.status === 401 &&
      sessionTokenInMemory &&
      ['SESSION_REVOKED', 'SESSION_IDLE_EXPIRED', 'SESSION_ABSOLUTE_EXPIRED', 'INVALID_TOKEN', 'SESSION_NOT_FOUND'].includes(code)
    ) {
      sessionTokenInMemory = null;
      onSessionInvalidated?.(message);
    }
    throw new ApiError(
      message,
      code,
      data.evaluation as PolicyEvaluationResult | undefined,
      data.currentSession as ZeroGateSession | undefined,
    );
  }

  return data as T;
}

export const api = {
  getDemoDirectory: () => apiFetch<{ accounts: DemoAccountInfo[] }>('/api/auth/demo-directory'),

  register: (payload: { email: string; displayName: string; password: string; department: string }) =>
    apiFetch<{ user: PublicUser; simulatedVerificationToken: string; message: string }>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  verifyEmail: (payload: { email: string; token: string }) =>
    apiFetch<{ ok: boolean; message: string; user?: PublicUser }>('/api/auth/verify-email', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  loginPassword: (payload: { email: string; password: string }) =>
    apiFetch<AuthChallengeResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  loginGoogleSso: (idToken: string) =>
    apiFetch<AuthChallengeResponse>('/api/auth/sso-google', {
      method: 'POST',
      body: JSON.stringify({ idToken }),
    }),

  beginTotpSetup: (challengeToken?: string) =>
    apiFetch<TotpSetupResponse>('/api/auth/mfa/totp/setup', {
      method: 'POST',
      body: JSON.stringify(challengeToken ? { challengeToken } : {}),
    }),

  activateTotpSetup: (payload: { code: string; challengeToken?: string }) =>
    apiFetch<{ ok: boolean; message: string; authResponse?: AuthChallengeResponse }>('/api/auth/mfa/totp/activate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  verifyTotpChallenge: (payload: { challengeToken: string; code: string }) =>
    apiFetch<AuthChallengeResponse>('/api/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getDemoTotpPreview: (challengeToken?: string) =>
    apiFetch<{ code: string; secondsRemaining: number; email: string }>('/api/auth/mfa/demo-code', {
      method: 'POST',
      body: JSON.stringify(challengeToken ? { challengeToken } : {}),
    }),

  getWebAuthnRegisterOptions: () =>
    apiFetch<{
      challengeId: string;
      challenge: string;
      rpName: string;
      user?: { id: string; name: string; displayName: string };
    }>('/api/auth/webauthn/register-options', { method: 'POST', body: '{}' }),

  verifyWebAuthnRegistration: (payload: {
    challengeId: string;
    credentialId: string;
    publicKeyB64: string;
    label: string;
    simulated: boolean;
  }) =>
    apiFetch<{ ok: boolean; message: string; user: PublicUser }>('/api/auth/webauthn/register-verify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getWebAuthnAuthOptions: () =>
    apiFetch<{
      challengeId: string;
      challenge: string;
      allowCredentials: Array<{ id: string; type: 'public-key' }>;
    }>('/api/auth/webauthn/auth-options', { method: 'POST', body: '{}' }),

  verifyWebAuthnAuth: (payload: {
    challengeId: string;
    credentialId: string;
    email?: string;
    challengeToken?: string;
    simulated: boolean;
  }) =>
    apiFetch<AuthChallengeResponse>('/api/auth/webauthn/auth-verify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  issueSimulatedCert: () =>
    apiFetch<{ cert: SimulatedClientCert; user: PublicUser }>('/api/auth/cert/issue', {
      method: 'POST',
      body: '{}',
    }),

  revokeSimulatedCert: (serialNumber: string) =>
    apiFetch<{ ok: boolean; user: PublicUser }>('/api/auth/cert/revoke', {
      method: 'POST',
      body: JSON.stringify({ serialNumber }),
    }),

  authSimulatedCert: (payload: { email: string; serialNumber?: string; challengeToken?: string }) =>
    apiFetch<AuthChallengeResponse>('/api/auth/cert/authenticate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getSessionState: (peek = false) =>
    apiFetch<{
      user: PublicUser;
      currentSession: ZeroGateSession;
      sessions: ZeroGateSession[];
      devices: RegisteredDevice[];
      policies: ZeroTrustPolicy[];
      lastEvaluation: PolicyEvaluationResult | null;
      auditLogs: AuditEventRecord[];
      auditChain: { valid: boolean; totalRecords: number; brokenAtSeq?: number };
      persistence: PersistenceStatus;
      liveEvents: ZeroGateLiveEvent[];
    }>(`/api/sessions/me${peek ? '?peek=1' : ''}`),

  revokeSession: (payload: { sessionId?: string; allOthers?: boolean }) =>
    apiFetch<{ ok: boolean; sessions: ZeroGateSession[] }>('/api/sessions/revoke', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  simulateIdleTimeout: () =>
    apiFetch<{ ok: boolean; message: string }>('/api/sessions/simulate-idle-timeout', {
      method: 'POST',
      body: '{}',
    }),

  logout: () =>
    apiFetch<{ ok: boolean }>('/api/sessions/logout', {
      method: 'POST',
      body: '{}',
    }),

  adminGetUsers: () => apiFetch<{ users: PublicUser[] }>('/api/admin/users'),

  adminDecideUser: (userId: string, payload: { approvalStatus?: ApprovalStatus; role?: UserRole }) =>
    apiFetch<{ user: PublicUser }>(`/api/admin/users/${encodeURIComponent(userId)}/decision`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Phase 2
  getDevices: () => apiFetch<{ devices: RegisteredDevice[]; myDevices: RegisteredDevice[] }>('/api/devices'),

  registerDevice: (payload: { name: string; fingerprint: string; posture: DevicePosture }) =>
    apiFetch<{ device: RegisteredDevice }>('/api/devices/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateDevicePosture: (deviceId: string, patch: Partial<DevicePosture>) =>
    apiFetch<{ device: RegisteredDevice }>(`/api/devices/${encodeURIComponent(deviceId)}/posture`, {
      method: 'POST',
      body: JSON.stringify(patch),
    }),

  getPolicies: () => apiFetch<{ policies: ZeroTrustPolicy[] }>('/api/policies'),

  updatePolicy: (policyId: string, patch: Partial<ZeroTrustPolicy>) =>
    apiFetch<{ policy: ZeroTrustPolicy }>(`/api/policies/${encodeURIComponent(policyId)}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    }),

  evaluatePep: (payload: {
    deviceId?: string;
    scope: PolicyScope;
    context: AccessContext;
    autoRevokeOnDeny?: boolean;
  }) =>
    apiFetch<{ evaluation: PolicyEvaluationResult; currentSession: ZeroGateSession }>('/api/pep/evaluate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  fulfillStepUpMfa: (code: string) =>
    apiFetch<{ ok: boolean; message: string; currentSession: ZeroGateSession }>('/api/sessions/step-up', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  // Phase 3: App Portal, SDP, Tunnel & ZTNA Proxy
  getPortalState: () =>
    apiFetch<{
      visibleApps: InternalAppDescriptor[];
      hiddenAppCount: number;
      requestableApps: Array<{ id: InternalAppId; name: string; category: string }>;
      myRequests: AppAccessRequest[];
      allRequests: AppAccessRequest[];
      tunnel: SecureTunnelState;
    }>('/api/portal/state'),

  setTunnelConnected: (connected: boolean) =>
    apiFetch<{ tunnel: SecureTunnelState }>('/api/portal/tunnel', {
      method: 'POST',
      body: JSON.stringify({ connected }),
    }),

  submitAppAccessRequest: (payload: { appId: InternalAppId; justification: string; durationHours: number }) =>
    apiFetch<{ ok: boolean; message: string; request?: AppAccessRequest }>('/api/portal/requests', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  decideAppAccessRequest: (requestId: string, payload: { decision: 'approved' | 'rejected'; note?: string }) =>
    apiFetch<{ ok: boolean; message: string; request?: AppAccessRequest }>(
      `/api/portal/requests/${encodeURIComponent(requestId)}/decide`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),

  accessProxiedApp: (appId: InternalAppId, payload: { deviceId?: string; context: AccessContext }) =>
    apiFetch<ProxiedAppResponse>(`/api/proxy/${encodeURIComponent(appId)}/access`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  executeProxiedAppAction: (
    appId: InternalAppId,
    payload: { deviceId?: string; context: AccessContext; actionType: string; targetId?: string },
  ) =>
    apiFetch<ProxiedAppResponse>(`/api/proxy/${encodeURIComponent(appId)}/action`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Phase 4: SecOps, Threat Detection, DLP, DNS/Firewall, SIEM & Attack Simulator
  getSecOpsOverview: () => apiFetch<SecOpsOverviewResponse>('/api/secops/overview'),

  getAnalyticsOverview: (range: AnalyticsTimeRange = '7d') =>
    apiFetch<AnalyticsOverviewResponse>(`/api/analytics/overview?range=${encodeURIComponent(range)}`),

  markNotificationRead: (notificationId?: string) =>
    apiFetch<{ ok: boolean }>('/api/secops/notifications/read', {
      method: 'POST',
      body: JSON.stringify(notificationId ? { notificationId } : {}),
    }),

  updateAlertStatus: (alertId: string, status: 'acknowledged' | 'resolved') =>
    apiFetch<{ alert: ThreatAlert }>(`/api/secops/alerts/${encodeURIComponent(alertId)}/status`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    }),

  inspectTrafficDlp: (payload: { payload: string; source?: string }) =>
    apiFetch<{ result: DlpInspectionResult }>('/api/secops/dlp/inspect', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  testDnsLookup: (domain: string) =>
    apiFetch<{ allowed: boolean; matchedRule: DnsBlockRule | null; domain: string; message: string }>(
      '/api/secops/dns/test',
      {
        method: 'POST',
        body: JSON.stringify({ domain }),
      },
    ),

  addOrToggleDnsRule: (payload: { ruleId?: string; domain?: string; category?: DnsBlockRule['category'] }) =>
    apiFetch<{ rule: DnsBlockRule }>('/api/secops/dns/rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  testFirewallPacket: (context: AccessContext) =>
    apiFetch<{ allowed: boolean; matchedRule: FirewallRule | null; message: string }>('/api/secops/firewall/test', {
      method: 'POST',
      body: JSON.stringify({ context }),
    }),

  toggleFirewallRule: (ruleId: string) =>
    apiFetch<{ rule: FirewallRule }>(`/api/secops/firewall/rules/${encodeURIComponent(ruleId)}/toggle`, {
      method: 'POST',
      body: '{}',
    }),

  exportSiemJson: () => apiFetch<Record<string, unknown>>('/api/secops/siem/export'),

  dispatchSiemWebhook: (payload: { targetUrl: string; simulatedReceiver: boolean }) =>
    apiFetch<{ delivery: SiemWebhookDelivery }>('/api/secops/siem/webhook', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getAttackSimulatorTarget: (targetEmail?: string) =>
    apiFetch<{
      targets: Array<{ email: string; displayName: string; role: UserRole; department: string }>;
      snapshot: AttackSimulatorTargetSnapshot;
    }>(
      `/api/secops/attack-simulator/target${targetEmail ? `?targetEmail=${encodeURIComponent(targetEmail)}` : ''}`,
    ),

  resetAttackSimulatorTarget: (targetEmail?: string) =>
    apiFetch<{ snapshot: AttackSimulatorTargetSnapshot; message: string }>('/api/secops/attack-simulator/reset', {
      method: 'POST',
      body: JSON.stringify(targetEmail ? { targetEmail } : {}),
    }),

  runAttackSimulation: (payload: {
    scenario: AttackScenarioType;
    targetEmail?: string;
    devicePatch?: Partial<DevicePosture>;
    travelConfig?: Partial<AttackTravelConfig>;
  }) =>
    apiFetch<{ simulation: AttackSimulationResult }>('/api/secops/attack-simulator', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  resetBaseline: () =>
    apiFetch<{ ok: boolean; persistence: PersistenceStatus; message: string }>('/api/admin/baseline-reset', {
      method: 'POST',
      body: '{}',
    }),

  generateAiTriage: (alertId?: string) =>
    apiFetch<{ brief: AiTriageBrief }>('/api/secops/ai/triage', {
      method: 'POST',
      body: JSON.stringify(alertId ? { alertId } : {}),
    }),

  generateAiPolicyDraft: (payload: { prompt: string; targetScope?: PolicyScope }) =>
    apiFetch<{ draft: AiPolicyDraftResult }>('/api/secops/ai/policy-draft', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
};

export function subscribeToLiveEvents(
  onEvent: (event: ZeroGateLiveEvent) => void,
  onStatusChange?: (status: 'connecting' | 'live' | 'reconnecting') => void,
): () => void {
  const controller = new AbortController();
  let stopped = false;

  async function connect() {
    while (!stopped && !controller.signal.aborted) {
      const token = sessionTokenInMemory;
      if (!token) return;
      onStatusChange?.('connecting');
      try {
        const res = await fetch('/api/events/stream', {
          headers: { Authorization: `Bearer ${token}` },
          signal: controller.signal,
        });
        if (res.status === 401) {
          const errData = (await res.json().catch(() => ({}))) as { message?: string };
          sessionTokenInMemory = null;
          onSessionInvalidated?.(errData.message || 'Session expired or revoked.');
          return;
        }
        if (!res.ok || !res.body) {
          throw new Error(`Stream HTTP ${res.status}`);
        }
        onStatusChange?.('live');
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (!stopped && !controller.signal.aborted) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split('\n\n');
          buffer = frames.pop() ?? '';
          for (const frame of frames) {
            const lines = frame.split('\n');
            for (const line of lines) {
              if (line.startsWith('data:')) {
                const jsonText = line.slice(5).trim();
                if (!jsonText) continue;
                try {
                  const evt = JSON.parse(jsonText) as ZeroGateLiveEvent;
                  onEvent(evt);
                } catch {
                  // Ignore malformed SSE payload chunk
                }
              }
            }
          }
        }
      } catch {
        if (stopped || controller.signal.aborted) return;
      }
      if (!stopped && !controller.signal.aborted) {
        onStatusChange?.('reconnecting');
        await new Promise((r) => setTimeout(r, 2500));
      }
    }
  }

  void connect();

  return () => {
    stopped = true;
    controller.abort();
  };
}

