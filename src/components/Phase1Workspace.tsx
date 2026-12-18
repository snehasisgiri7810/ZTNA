import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  BarChart3,
  Shield,
  KeyRound,
  Clock,
  UserCheck,
  ScrollText,
  Fingerprint,
  FileKey2,
  LogOut,
  Trash2,
  CheckCircle2,
  XCircle,
  Laptop,
  SlidersHorizontal,
  AppWindow,
  ShieldAlert,
  Network,
  Siren,
} from 'lucide-react';
import { api, subscribeToLiveEvents } from '../api/client';
import { syncWorkspaceToFirestore, type FirestoreSyncSummary } from '../firebase';
import { createPasskeyCredential } from '../utils/webauthn';
import { AnalyticsDashboardPanel } from './AnalyticsDashboardPanel';
import { OverviewDashboardPanel } from './OverviewDashboardPanel';
import { DevicePosturePanel } from './DevicePosturePanel';
import { PolicyEnforcementPanel } from './PolicyEnforcementPanel';
import { AppPortalPanel } from './AppPortalPanel';
import { SecurityOpsPanel } from './SecurityOpsPanel';
import { AttackSimulatorPanel } from './AttackSimulatorPanel';
import { ArchitectureDiagramModal } from './ArchitectureDiagramModal';
import type {
  AuditEventRecord,
  PersistenceStatus,
  PolicyEvaluationResult,
  PublicUser,
  RegisteredDevice,
  TotpSetupResponse,
  UserRole,
  ZeroGateLiveEvent,
  ZeroGateSession,
  ZeroTrustPolicy,
} from '../../shared/types';

interface Phase1WorkspaceProps {
  initialUser: PublicUser;
  initialSession: ZeroGateSession;
  onSignOut: (reason?: string) => void;
}

type SectionKey =
  | 'overview'
  | 'analytics'
  | 'identity'
  | 'devices'
  | 'policies'
  | 'portal'
  | 'secops'
  | 'simulator'
  | 'sessions'
  | 'approvals'
  | 'audit';

function formatCountdown(ms: number): string {
  if (ms <= 0) return '00:00';
  const totalSec = Math.floor(ms / 1000);
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hrs > 0) {
    return `${hrs}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
  }
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function Phase1Workspace({ initialUser, initialSession, onSignOut }: Phase1WorkspaceProps) {
  const [section, setSection] = useState<SectionKey>('overview');
  const [user, setUser] = useState<PublicUser>(initialUser);
  const [currentSession, setCurrentSession] = useState<ZeroGateSession>(initialSession);
  const [sessions, setSessions] = useState<ZeroGateSession[]>([initialSession]);
  const [auditLogs, setAuditLogs] = useState<AuditEventRecord[]>([]);
  const [auditChain, setAuditChain] = useState<{ valid: boolean; totalRecords: number }>({
    valid: true,
    totalRecords: 0,
  });
  const [managedUsers, setManagedUsers] = useState<PublicUser[]>([]);
  const [devices, setDevices] = useState<RegisteredDevice[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [policies, setPolicies] = useState<ZeroTrustPolicy[]>([]);
  const [lastEvaluation, setLastEvaluation] = useState<PolicyEvaluationResult | null>(null);
  const [persistence, setPersistence] = useState<PersistenceStatus | null>(null);
  const [liveEvents, setLiveEvents] = useState<ZeroGateLiveEvent[]>([]);
  const [streamStatus, setStreamStatus] = useState<'connecting' | 'live' | 'reconnecting'>('connecting');
  const [firestoreSync, setFirestoreSync] = useState<FirestoreSyncSummary | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [archModalOpen, setArchModalOpen] = useState(false);

  // TOTP re-enrollment / enrollment panel
  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [passkeyLabel, setPasskeyLabel] = useState('Workstation Passkey');

  const onSignOutRef = useRef(onSignOut);
  onSignOutRef.current = onSignOut;
  const sessionIdRef = useRef(currentSession.id);
  sessionIdRef.current = currentSession.id;

  const refreshState = useCallback(async (peek = false) => {
    try {
      const data = await api.getSessionState(peek);
      setUser(data.user);
      setCurrentSession(data.currentSession);
      setSessions(data.sessions);
      setDevices(data.devices || []);
      setPolicies(data.policies || []);
      setLastEvaluation(data.lastEvaluation || null);
      setAuditLogs(data.auditLogs);
      setAuditChain(data.auditChain);
      setPersistence(data.persistence || null);
      if (Array.isArray(data.liveEvents) && data.liveEvents.length > 0) {
        setLiveEvents((prev) => {
          const seen = new Set(prev.map((e) => e.id));
          const merged = [...prev];
          for (const evt of data.liveEvents) {
            if (!seen.has(evt.id)) {
              merged.push(evt);
              seen.add(evt.id);
            }
          }
          return merged.sort((a, b) => b.timestamp - a.timestamp).slice(0, 60);
        });
      }
      if (data.user.role === 'admin') {
        const adminRes = await api.adminGetUsers();
        setManagedUsers(adminRes.users);
      }
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to refresh session state.');
    }
  }, []);

  useEffect(() => {
    refreshState(true);
  }, [refreshState]);

  useEffect(() => {
    let refreshTimer: ReturnType<typeof setTimeout> | null = null;
    const unsubscribe = subscribeToLiveEvents(
      (evt) => {
        if (evt.type === 'session_revoked' && evt.sessionId === sessionIdRef.current) {
          onSignOutRef.current(evt.detail || 'Your session was revoked immediately by Zero Trust policy.');
          return;
        }
        setLiveEvents((prev) => [evt, ...prev.filter((e) => e.id !== evt.id)].slice(0, 60));
        if (
          evt.type === 'alert' ||
          evt.type === 'policy_updated' ||
          evt.type === 'posture_updated' ||
          evt.type === 'access_request'
        ) {
          if (refreshTimer) clearTimeout(refreshTimer);
          refreshTimer = setTimeout(() => {
            void refreshState(true);
          }, 250);
        }
      },
      (status) => setStreamStatus(status),
    );
    return () => {
      if (refreshTimer) clearTimeout(refreshTimer);
      unsubscribe();
    };
  }, [refreshState]);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  async function handleSyncFirestore() {
    setErrorMessage(null);
    try {
      let alertsForSync: Array<{
        id: string;
        category: string;
        severity: 'low' | 'medium' | 'high' | 'critical';
        title: string;
        status: 'open' | 'acknowledged' | 'resolved';
      }> = [];
      if (user.role === 'admin') {
        const secops = await api.getSecOpsOverview();
        alertsForSync = secops.alerts;
      }
      const summary = await syncWorkspaceToFirestore({
        devices,
        policies,
        alerts: alertsForSync,
        isAdmin: user.role === 'admin',
        zgUserId: user.id,
      });
      setFirestoreSync(summary);
      setStatusMessage(summary.detail);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Firestore sync failed.');
    }
  }

  async function handleResetBaseline() {
    setErrorMessage(null);
    try {
      const res = await api.resetBaseline();
      setPersistence(res.persistence);
      setStatusMessage(res.message);
      await refreshState(true);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Baseline reset failed.');
    }
  }

  async function handleStartTotpEnrollment() {
    setErrorMessage(null);
    setBusy(true);
    try {
      const res = await api.beginTotpSetup();
      setTotpSetup(res);
      setTotpCode('');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Could not initialize TOTP setup.');
    } finally {
      setBusy(false);
    }
  }

  async function handleActivateTotp(e: React.FormEvent) {
    e.preventDefault();
    setErrorMessage(null);
    setBusy(true);
    try {
      const res = await api.activateTotpSetup({ code: totpCode });
      setStatusMessage(res.message);
      setTotpSetup(null);
      setTotpCode('');
      await refreshState(false);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Invalid TOTP code.');
    } finally {
      setBusy(false);
    }
  }

  async function handleEnrollPasskey(forceSimulated = false) {
    setErrorMessage(null);
    setStatusMessage(null);
    setBusy(true);
    try {
      const opts = await api.getWebAuthnRegisterOptions();
      if (!forceSimulated && opts.user) {
        const res = await createPasskeyCredential({
          challenge: opts.challenge,
          rpName: opts.rpName,
          user: opts.user,
        });
        if (!('error' in res)) {
          const verified = await api.verifyWebAuthnRegistration({
            challengeId: opts.challengeId,
            credentialId: res.credentialId,
            publicKeyB64: res.publicKeyB64,
            label: passkeyLabel,
            simulated: false,
          });
          setUser(verified.user);
          setStatusMessage('FIDO2 WebAuthn passkey enrolled.');
          await refreshState(false);
          return;
        }
        setErrorMessage(`${res.error} You can register a SIMULATED passkey below for testing.`);
        return;
      }

      const simId = `sim_pk_${crypto.randomUUID().slice(0, 12)}`;
      const verified = await api.verifyWebAuthnRegistration({
        challengeId: opts.challengeId,
        credentialId: simId,
        publicKeyB64: 'c2ltdWxhdGVkX3B1YmxpY19rZXk',
        label: `${passkeyLabel} (SIMULATED)`,
        simulated: true,
      });
      setUser(verified.user);
      setStatusMessage('Simulated WebAuthn passkey enrolled.');
      await refreshState(false);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Passkey enrollment failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleIssueCert() {
    setErrorMessage(null);
    setBusy(true);
    try {
      const res = await api.issueSimulatedCert();
      setUser(res.user);
      setStatusMessage(`Issued simulated client certificate ${res.cert.serialNumber}.`);
      await refreshState(false);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to issue certificate.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeCert(serialNumber: string) {
    setErrorMessage(null);
    setBusy(true);
    try {
      const res = await api.revokeSimulatedCert(serialNumber);
      setUser(res.user);
      setStatusMessage(`Revoked certificate ${serialNumber}.`);
      await refreshState(false);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to revoke certificate.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeSession(sessionId: string) {
    setErrorMessage(null);
    setBusy(true);
    try {
      await api.revokeSession({ sessionId });
      if (sessionId === currentSession.id) {
        onSignOut('You revoked your active ZeroGate session.');
        return;
      }
      setStatusMessage(`Revoked session ${sessionId}.`);
      await refreshState(false);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to revoke session.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeOtherSessions() {
    setErrorMessage(null);
    setBusy(true);
    try {
      await api.revokeSession({ allOthers: true });
      setStatusMessage('Revoked all other active sessions.');
      await refreshState(false);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to revoke sessions.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSimulateIdleTimeout() {
    setErrorMessage(null);
    setBusy(true);
    try {
      await api.simulateIdleTimeout();
      // Immediately verify against server Policy Administrator to demonstrate real enforcement
      await api.getSessionState(true);
    } catch (err) {
      onSignOut(err instanceof Error ? err.message : 'Session expired due to idle timeout.');
    } finally {
      setBusy(false);
    }
  }

  async function handleAdminDecision(targetId: string, patch: { approvalStatus?: 'approved' | 'rejected'; role?: UserRole }) {
    setErrorMessage(null);
    setBusy(true);
    try {
      await api.adminDecideUser(targetId, patch);
      setStatusMessage('Updated user access decision.');
      await refreshState(false);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to update user.');
    } finally {
      setBusy(false);
    }
  }

  const idleRemainingMs = currentSession.lastActivityAt + currentSession.idleTimeoutMs - nowMs;
  const absRemainingMs = currentSession.absoluteExpiresAt - nowMs;
  const pendingApprovalsCount = managedUsers.filter((u) => u.approvalStatus === 'pending').length;

  const navItems: Array<{ key: SectionKey; label: string; icon: typeof Shield; adminOnly?: boolean }> = [
    { key: 'overview', label: 'Overview & Live Feed', icon: Activity },
    { key: 'analytics', label: 'Analytics & Trends', icon: BarChart3 },
    { key: 'identity', label: 'Identity & MFA', icon: KeyRound },
    { key: 'devices', label: 'Device & Posture', icon: Laptop },
    { key: 'policies', label: 'Policies & PEP', icon: SlidersHorizontal },
    { key: 'portal', label: 'App Portal & Proxy', icon: AppWindow },
    { key: 'secops', label: user.role === 'admin' ? 'SecOps & Admin' : 'Alerts & DLP', icon: ShieldAlert },
    { key: 'simulator', label: 'Attack Simulator', icon: Siren, adminOnly: true },
    { key: 'sessions', label: 'Session Manager', icon: Clock },
    { key: 'approvals', label: `User Approvals${pendingApprovalsCount > 0 ? ` (${pendingApprovalsCount})` : ''}`, icon: UserCheck, adminOnly: true },
    { key: 'audit', label: 'Auth Audit Trail', icon: ScrollText },
  ];

  const sectionTitles: Record<SectionKey, string> = {
    overview: 'Zero Trust Executive Overview & Live Telemetry',
    analytics: 'Zero Trust Analytics, Policy Violations & Trust Trends',
    identity: 'Identity & Multi-Factor Credentials',
    devices: 'Device Registration, Posture & Endpoint Security Agent',
    policies: 'Zero Trust Policy Engine, Risk Score & Enforcement Point',
    portal: 'Application Access Portal, SDP & ZTNA Proxy',
    secops: user.role === 'admin' ? 'Security Operations, Threat Detection & Admin Command Center' : 'User Activity Monitor, Alerts & Traffic DLP',
    simulator: 'Live Zero Trust Attack Simulator (SIMULATED)',
    sessions: 'Policy Administrator Session Manager',
    approvals: 'Identity Verification & Admin Approval Queue',
    audit: 'Tamper-Evident Authentication Audit Trail',
  };

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col lg:flex-row">
      {/* Sidebar */}
      <aside className="w-full lg:w-64 bg-white border-b lg:border-b-0 lg:border-r border-slate-200 flex flex-col justify-between shrink-0">
        <div className="p-5 space-y-6">
          <div className="flex items-center justify-between lg:block">
            <span className="font-display text-lg font-bold tracking-tight text-slate-900">
              ZeroGate
            </span>
            <p className="text-xs text-slate-500 mt-0.5 hidden lg:block">
              Phase 4 · SecOps &amp; Admin
            </p>
          </div>

          <nav className="flex lg:flex-col gap-1 overflow-x-auto" aria-label="Workspace navigation">
            {navItems
              .filter((item) => !item.adminOnly || user.role === 'admin')
              .map((item) => {
                const Icon = item.icon;
                const active = section === item.key;
                return (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => setSection(item.key)}
                    className={`flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 text-left ${
                      active
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
          </nav>

          <div className="hidden lg:block border-t border-slate-200 pt-4 space-y-2">
            <p className="text-xs font-semibold text-slate-700">Delivery Phases</p>
            <ul className="space-y-1.5 text-xs text-slate-500">
              <li className="text-teal-800 font-medium">1. Auth &amp; MFA — Active</li>
              <li className="text-teal-800 font-medium">2. Devices &amp; Policy — Active</li>
              <li className="text-teal-800 font-medium">3. App Portal &amp; Proxy — Active</li>
              <li className="text-teal-800 font-medium">4. Threats &amp; Admin — Active</li>
            </ul>
          </div>
        </div>

        <div className="hidden lg:block p-5 border-t border-slate-200 text-xs space-y-1">
          <p className="font-medium text-slate-900 truncate">{user.displayName}</p>
          <p className="text-slate-500 truncate capitalize">
            {user.role} · {user.department}
          </p>
          <p className="font-mono text-slate-500 truncate">{user.email}</p>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="bg-white border-b border-slate-200 px-6 h-16 flex items-center justify-between gap-6">
          <div className="min-w-0">
            <h1 className="font-display text-sm sm:text-base font-semibold text-slate-900 truncate">
              {sectionTitles[section]}
            </h1>
            <p className="text-xs text-slate-500 truncate">
              Idle timeout <span className="font-mono text-slate-700">{formatCountdown(idleRemainingMs)}</span>
              {' · '}
              Max lifetime <span className="font-mono text-slate-700">{formatCountdown(absRemainingMs)}</span>
            </p>
          </div>
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setArchModalOpen(true)}
              aria-label="Open architecture diagram"
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
            >
              <Network className="w-3.5 h-3.5 text-teal-800" aria-hidden="true" />
              <span className="hidden sm:inline">Architecture</span>
            </button>
            <button
              type="button"
              onClick={async () => {
                await api.logout().catch(() => {});
                onSignOut('Signed out of ZeroGate.');
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
              Sign Out
            </button>
          </div>
        </header>

        <main className="flex-1 max-w-6xl w-full mx-auto p-6 space-y-6">
          {statusMessage && (
            <div role="status" className="p-3.5 rounded-lg bg-teal-50 border border-teal-200 text-xs text-teal-900 flex items-center justify-between gap-4">
              <span>{statusMessage}</span>
              <button type="button" onClick={() => setStatusMessage(null)} className="font-medium underline shrink-0">
                Dismiss
              </button>
            </div>
          )}

          {errorMessage && (
            <div role="alert" className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-900 flex items-center justify-between gap-4">
              <span>{errorMessage}</span>
              <button type="button" onClick={() => setErrorMessage(null)} className="font-medium underline shrink-0">
                Dismiss
              </button>
            </div>
          )}

          {section === 'overview' && (
            <OverviewDashboardPanel
              user={user}
              currentSession={currentSession}
              devices={devices}
              policies={policies}
              lastEvaluation={lastEvaluation}
              auditChain={auditChain}
              persistence={persistence}
              liveEvents={liveEvents}
              streamStatus={streamStatus}
              firestoreSync={firestoreSync}
              onSyncFirestore={handleSyncFirestore}
              onResetBaseline={handleResetBaseline}
              onJumpSection={(target) => setSection(target)}
            />
          )}

          {section === 'analytics' && (
            <AnalyticsDashboardPanel
              refreshSignal={auditChain.totalRecords}
              onJumpSection={(target) => setSection(target)}
              onError={(msg) => setErrorMessage(msg)}
            />
          )}

          {section === 'identity' && (
            <div className="space-y-6">
              {/* Summary Strip */}
              <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1">
                  <p className="text-xs text-slate-500">Identity Status</p>
                  <p className="text-sm font-semibold text-green-700">Verified &amp; Approved</p>
                  <p className="text-xs text-slate-500 capitalize">
                    {user.role} · {user.authProvider === 'google' ? 'Google SSO' : 'Local IdP'}
                  </p>
                </div>
                <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1">
                  <p className="text-xs text-slate-500">Session Factors (AMR)</p>
                  <p className="text-sm font-mono font-semibold text-slate-900 truncate">
                    {currentSession.authMethods.join(' + ')}
                  </p>
                  <p className="text-xs text-slate-500">Verified by Policy Administrator</p>
                </div>
                <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1">
                  <p className="text-xs text-slate-500">TOTP Authenticator</p>
                  <p className={`text-sm font-semibold ${user.mfaEnrolled ? 'text-green-700' : 'text-amber-700'}`}>
                    {user.mfaEnrolled ? 'Enrolled (RFC 6238)' : 'Not Enrolled'}
                  </p>
                  <p className="text-xs text-slate-500">SHA-1 6-digit 30s window</p>
                </div>
                <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1">
                  <p className="text-xs text-slate-500">Active Credentials</p>
                  <p className="text-sm font-mono font-semibold text-slate-900">
                    {user.webauthnCredentials.length} Passkeys / {user.clientCerts.filter((c) => !c.revoked).length} Certs
                  </p>
                  <p className="text-xs text-slate-500">WebAuthn + Simulated mTLS</p>
                </div>
              </section>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* TOTP & WebAuthn Passkeys */}
                <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-5">
                  <div className="flex items-center justify-between gap-4 border-b border-slate-100 pb-3">
                    <div>
                      <h2 className="font-display text-sm font-semibold text-slate-900">
                        TOTP &amp; Biometric Passkeys (WebAuthn)
                      </h2>
                      <p className="text-xs text-slate-500">Manage phishing-resistant second factors</p>
                    </div>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={handleStartTotpEnrollment}
                      className="px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg whitespace-nowrap shrink-0"
                    >
                      {user.mfaEnrolled ? 'Rotate TOTP Key' : 'Enroll TOTP'}
                    </button>
                  </div>

                  {totpSetup && (
                    <form onSubmit={handleActivateTotp} className="p-4 bg-slate-50 border border-slate-200 rounded-lg space-y-3">
                      <div className="flex flex-col sm:flex-row gap-4 items-center">
                        <img
                          src={totpSetup.qrDataUrl}
                          alt="TOTP QR Code"
                          className="w-32 h-32 bg-white p-1 border border-slate-200 rounded"
                        />
                        <div className="space-y-1.5 min-w-0">
                          <p className="text-xs font-semibold text-slate-900">New Authenticator Secret</p>
                          <p className="text-xs font-mono text-slate-700 break-all">{totpSetup.secret}</p>
                        </div>
                      </div>
                      <div className="flex gap-2">
                        <input
                          type="text"
                          maxLength={6}
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                          placeholder="6-digit code"
                          aria-label="6-digit confirmation code"
                          className="flex-1 px-3 py-1.5 text-sm font-mono border border-slate-300 rounded-lg bg-white"
                        />
                        <button
                          type="submit"
                          disabled={busy || totpCode.length !== 6}
                          className="px-3.5 py-1.5 text-xs font-semibold text-white bg-slate-900 rounded-lg disabled:opacity-50"
                        >
                          Activate
                        </button>
                      </div>
                    </form>
                  )}

                  <div className="space-y-3">
                    <div className="flex flex-col sm:flex-row gap-2">
                      <input
                        type="text"
                        value={passkeyLabel}
                        onChange={(e) => setPasskeyLabel(e.target.value)}
                        aria-label="Passkey label"
                        placeholder="Passkey device label"
                        className="flex-1 px-3 py-2 text-xs border border-slate-300 rounded-lg"
                      />
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleEnrollPasskey(false)}
                        className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 whitespace-nowrap"
                      >
                        <Fingerprint className="w-3.5 h-3.5" aria-hidden="true" />
                        Register Passkey
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleEnrollPasskey(true)}
                        className="px-3 py-2 text-xs font-medium text-amber-900 bg-amber-50 border border-amber-300 rounded-lg hover:bg-amber-100 whitespace-nowrap"
                      >
                        Register (SIMULATED)
                      </button>
                    </div>

                    {user.webauthnCredentials.length === 0 ? (
                      <p className="text-xs text-slate-500 py-2">No passkeys registered yet.</p>
                    ) : (
                      <ul className="divide-y divide-slate-100 border-t border-slate-100">
                        {user.webauthnCredentials.map((cred) => (
                          <li key={cred.id} className="py-2.5 flex items-center justify-between gap-3 text-xs">
                            <div>
                              <p className="font-medium text-slate-900">{cred.label}</p>
                              <p className="font-mono text-slate-500">{cred.id}</p>
                            </div>
                            <span className="text-slate-500 shrink-0">
                              {cred.simulated ? 'SIMULATED' : 'FIDO2 WebAuthn'}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </section>

                {/* Simulated Client Certificates */}
                <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
                  <div className="flex items-center justify-between gap-4 border-b border-slate-100 pb-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <h2 className="font-display text-sm font-semibold text-slate-900">
                          mTLS Client Certificates
                        </h2>
                        <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
                          SIMULATED
                        </span>
                      </div>
                      <p className="text-xs text-slate-500">
                        Simulated X.509 device certificates for mutual TLS authentication
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={handleIssueCert}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 whitespace-nowrap shrink-0"
                    >
                      <FileKey2 className="w-3.5 h-3.5" aria-hidden="true" />
                      Issue Cert
                    </button>
                  </div>

                  {user.clientCerts.length === 0 ? (
                    <p className="text-xs text-slate-500">No client certificates issued.</p>
                  ) : (
                    <div className="divide-y divide-slate-100">
                      {user.clientCerts.map((cert) => (
                        <div key={cert.serialNumber} className="py-3 first:pt-0 last:pb-0 flex items-start justify-between gap-4">
                          <div className="min-w-0 space-y-1 text-xs">
                            <p className="font-mono font-semibold text-slate-900">
                              SN: {cert.serialNumber}
                            </p>
                            <p className="text-slate-600 truncate">{cert.issuerCn}</p>
                            <p className="font-mono text-slate-500 truncate">
                              SHA256: {cert.fingerprintSha256.slice(0, 28)}...
                            </p>
                            <p className={cert.revoked ? 'text-red-700 font-semibold' : 'text-green-700 font-semibold'}>
                              {cert.revoked ? 'Revoked' : `Valid until ${new Date(cert.expiresAt).toLocaleDateString()}`}
                            </p>
                          </div>
                          {!cert.revoked && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleRevokeCert(cert.serialNumber)}
                              className="px-2.5 py-1.5 text-xs font-medium text-red-700 border border-red-200 rounded-lg hover:bg-red-50 shrink-0"
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            </div>
          )}

          {section === 'sessions' && (
            <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-4">
                <div>
                  <h2 className="font-display text-sm font-semibold text-slate-900">
                    Active &amp; Recent ZeroGate Sessions
                  </h2>
                  <p className="text-xs text-slate-500">
                    15-minute idle timeout · 8-hour absolute timeout · Server-enforced token revocation
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleSimulateIdleTimeout}
                    className="px-3 py-1.5 text-xs font-medium text-amber-900 bg-amber-50 border border-amber-300 rounded-lg hover:bg-amber-100 whitespace-nowrap"
                  >
                    Test Idle Expiry
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleRevokeOtherSessions}
                    className="px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-lg hover:bg-slate-50 whitespace-nowrap"
                  >
                    End Other Sessions
                  </button>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2.5 pr-4 font-medium">Session ID</th>
                      <th className="py-2.5 pr-4 font-medium">Verified Factors</th>
                      <th className="py-2.5 pr-4 font-medium">Origin IP</th>
                      <th className="py-2.5 pr-4 font-medium">Status</th>
                      <th className="py-2.5 pr-4 font-medium text-right">Idle / Max Left</th>
                      <th className="py-2.5 text-right font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {sessions.map((s) => {
                      const isCurrent = s.id === currentSession.id;
                      const idleLeft = s.lastActivityAt + s.idleTimeoutMs - nowMs;
                      const absLeft = s.absoluteExpiresAt - nowMs;
                      return (
                        <tr key={s.id} className="hover:bg-slate-50">
                          <td className="py-3 pr-4 font-mono text-slate-900">
                            {s.id.slice(0, 14)}...{isCurrent ? ' (current)' : ''}
                          </td>
                          <td className="py-3 pr-4 font-mono text-slate-700">
                            {s.authMethods.join(', ')}
                          </td>
                          <td className="py-3 pr-4 font-mono text-slate-600">{s.ipAddress}</td>
                          <td className="py-3 pr-4">
                            <span
                              className={`font-semibold capitalize ${
                                s.status === 'active'
                                  ? 'text-green-700'
                                  : s.status === 'revoked'
                                    ? 'text-red-700'
                                    : 'text-amber-700'
                              }`}
                            >
                              {s.status}
                            </span>
                          </td>
                          <td className="py-3 pr-4 text-right font-mono text-slate-700">
                            {s.status === 'active'
                              ? `${formatCountdown(idleLeft)} / ${formatCountdown(absLeft)}`
                              : s.revokeReason || 'Ended'}
                          </td>
                          <td className="py-3 text-right">
                            {s.status === 'active' && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => handleRevokeSession(s.id)}
                                aria-label={`Revoke session ${s.id}`}
                                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-red-700 border border-red-200 rounded hover:bg-red-50"
                              >
                                <Trash2 className="w-3 h-3" aria-hidden="true" />
                                Revoke
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {section === 'approvals' && user.role === 'admin' && (
            <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
              <div className="border-b border-slate-100 pb-3">
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Identity Directory &amp; Admin Approval Queue
                </h2>
                <p className="text-xs text-slate-500">
                  Approve verified identities before they can obtain Zero Trust session tokens
                </p>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2.5 pr-4 font-medium">User</th>
                      <th className="py-2.5 pr-4 font-medium">Email Verified</th>
                      <th className="py-2.5 pr-4 font-medium">Role</th>
                      <th className="py-2.5 pr-4 font-medium">Approval</th>
                      <th className="py-2.5 text-right font-medium">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {managedUsers.map((u) => (
                      <tr key={u.id} className="hover:bg-slate-50">
                        <td className="py-3 pr-4">
                          <p className="font-medium text-slate-900">{u.displayName}</p>
                          <p className="font-mono text-slate-500">{u.email}</p>
                        </td>
                        <td className="py-3 pr-4">
                          <span className={u.emailVerified ? 'text-green-700 font-medium' : 'text-amber-700 font-medium'}>
                            {u.emailVerified ? 'Verified' : 'Unverified'}
                          </span>
                        </td>
                        <td className="py-3 pr-4">
                          <select
                            aria-label={`Role for ${u.email}`}
                            value={u.role}
                            disabled={busy || u.id === user.id}
                            onChange={(e) => handleAdminDecision(u.id, { role: e.target.value as UserRole })}
                            className="px-2 py-1 text-xs border border-slate-300 rounded bg-white"
                          >
                            <option value="admin">Admin</option>
                            <option value="employee">Employee</option>
                            <option value="contractor">Contractor</option>
                          </select>
                        </td>
                        <td className="py-3 pr-4">
                          <span
                            className={`font-semibold capitalize ${
                              u.approvalStatus === 'approved'
                                ? 'text-green-700'
                                : u.approvalStatus === 'rejected'
                                  ? 'text-red-700'
                                  : 'text-amber-700'
                            }`}
                          >
                            {u.approvalStatus}
                          </span>
                        </td>
                        <td className="py-3 text-right space-x-2 whitespace-nowrap">
                          {u.approvalStatus !== 'approved' && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleAdminDecision(u.id, { approvalStatus: 'approved' })}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-semibold text-white bg-teal-700 rounded hover:bg-teal-800"
                            >
                              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                              Approve
                            </button>
                          )}
                          {u.approvalStatus !== 'rejected' && u.id !== user.id && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleAdminDecision(u.id, { approvalStatus: 'rejected' })}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-red-700 border border-red-200 rounded hover:bg-red-50"
                            >
                              <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                              Reject
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {section === 'devices' && (
            <DevicePosturePanel
              devices={devices}
              selectedDeviceId={selectedDeviceId}
              onSelectDevice={setSelectedDeviceId}
              onDevicesChanged={() => refreshState(false)}
              onError={(msg) => setErrorMessage(msg)}
              onStatus={(msg) => setStatusMessage(msg)}
            />
          )}

          {section === 'policies' && (
            <PolicyEnforcementPanel
              user={user}
              session={currentSession}
              devices={devices}
              selectedDeviceId={selectedDeviceId}
              policies={policies}
              lastEvaluation={lastEvaluation}
              onEvaluated={async (res) => {
                setLastEvaluation(res.evaluation);
                setCurrentSession(res.currentSession);
                if (res.evaluation.revokedSession) {
                  onSignOut(res.currentSession.revokeReason || 'Session dynamically revoked by Zero Trust Policy.');
                  return;
                }
                setStatusMessage(
                  `PEP Verdict: ${res.evaluation.decision.toUpperCase()} (Risk ${res.evaluation.riskScore}/100, Posture ${res.evaluation.postureScore}/100).`,
                );
                await refreshState(false);
              }}
              onPoliciesUpdated={() => refreshState(false)}
              onError={(msg) => setErrorMessage(msg)}
              onStatus={(msg) => setStatusMessage(msg)}
            />
          )}

          {section === 'portal' && (
            <AppPortalPanel
              user={user}
              session={currentSession}
              devices={devices}
              selectedDeviceId={selectedDeviceId}
              onSessionSignOut={(reason) => onSignOut(reason)}
              onSessionRefresh={() => refreshState(false)}
              onError={(msg) => setErrorMessage(msg)}
              onStatus={(msg) => setStatusMessage(msg)}
            />
          )}

          {section === 'secops' && (
            <SecurityOpsPanel
              user={user}
              currentSession={currentSession}
              onJumpSection={(target) => setSection(target)}
              onRefreshWorkspace={() => refreshState(false)}
              onError={(msg) => setErrorMessage(msg)}
              onStatus={(msg) => setStatusMessage(msg)}
            />
          )}

          {section === 'simulator' && user.role === 'admin' && (
            <AttackSimulatorPanel
              onJumpSecOps={() => setSection('secops')}
              onRefreshWorkspace={() => refreshState(false)}
              onError={(msg) => setErrorMessage(msg)}
            />
          )}

          {section === 'audit' && (
            <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-3">
                <div>
                  <h2 className="font-display text-sm font-semibold text-slate-900">
                    Tamper-Evident Authentication Audit Trail
                  </h2>
                  <p className="text-xs text-slate-500">
                    Every identity, MFA, certificate, and session decision is SHA-256 hash-chained
                  </p>
                </div>
                <p className={`text-xs font-mono font-semibold ${auditChain.valid ? 'text-green-700' : 'text-red-700'}`}>
                  {auditChain.valid
                    ? `Chain Verified · ${auditChain.totalRecords} records`
                    : 'Chain Integrity Alert'}
                </p>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2 pr-3 font-medium">Seq</th>
                      <th className="py-2 pr-3 font-medium">Time</th>
                      <th className="py-2 pr-3 font-medium">Identity</th>
                      <th className="py-2 pr-3 font-medium">Event</th>
                      <th className="py-2 pr-3 font-medium">Outcome</th>
                      <th className="py-2 pr-3 font-medium">Detail</th>
                      <th className="py-2 font-medium text-right">SHA-256 Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {auditLogs.map((evt) => (
                      <tr key={evt.id} className="hover:bg-slate-50">
                        <td className="py-2.5 pr-3 font-mono text-slate-500">#{evt.seq}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-600 whitespace-nowrap">
                          {new Date(evt.timestamp).toLocaleTimeString()}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-700">{evt.userEmail}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-900">{evt.action}</td>
                        <td className="py-2.5 pr-3">
                          <span
                            className={`font-semibold uppercase ${
                              evt.outcome === 'allow'
                                ? 'text-green-700'
                                : evt.outcome === 'deny'
                                  ? 'text-red-700'
                                  : 'text-amber-700'
                            }`}
                          >
                            {evt.outcome}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 text-slate-600 max-w-xs truncate">{evt.detail}</td>
                        <td className="py-2.5 text-right font-mono text-slate-500">
                          {evt.hash.slice(0, 12)}...
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </main>
      </div>
      {archModalOpen && (
        <ArchitectureDiagramModal
          open={archModalOpen}
          onClose={() => setArchModalOpen(false)}
          initialLens={
            section === 'policies' || section === 'devices'
              ? 'pep'
              : section === 'secops' || section === 'simulator' || section === 'portal' || section === 'audit'
                ? 'secops'
                : 'full'
          }
        />
      )}
    </div>
  );
}
