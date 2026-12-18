import { useState } from 'react';
import {
  Activity,
  AppWindow,
  ArrowRight,
  BarChart3,
  Cloud,
  Database,
  Laptop,
  Radio,
  RotateCcw,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Siren,
  SlidersHorizontal,
} from 'lucide-react';
import type { FirestoreSyncSummary } from '../firebase';
import type {
  PersistenceStatus,
  PolicyEvaluationResult,
  PublicUser,
  RegisteredDevice,
  ZeroGateLiveEvent,
  ZeroGateSession,
  ZeroTrustPolicy,
} from '../../shared/types';

export type OverviewJumpSection =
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

interface OverviewDashboardPanelProps {
  user: PublicUser;
  currentSession: ZeroGateSession;
  devices: RegisteredDevice[];
  policies: ZeroTrustPolicy[];
  lastEvaluation: PolicyEvaluationResult | null;
  auditChain: { valid: boolean; totalRecords: number; brokenAtSeq?: number };
  persistence: PersistenceStatus | null;
  liveEvents: ZeroGateLiveEvent[];
  streamStatus: 'connecting' | 'live' | 'reconnecting';
  firestoreSync: FirestoreSyncSummary | null;
  onSyncFirestore: () => Promise<void>;
  onResetBaseline: () => Promise<void>;
  onJumpSection: (section: OverviewJumpSection) => void;
}

export function OverviewDashboardPanel({
  user,
  currentSession,
  devices,
  policies,
  lastEvaluation,
  auditChain,
  persistence,
  liveEvents,
  streamStatus,
  firestoreSync,
  onSyncFirestore,
  onResetBaseline,
  onJumpSection,
}: OverviewDashboardPanelProps) {
  const [eventFilter, setEventFilter] = useState<'all' | 'deny' | 'challenge' | 'allow'>('all');
  const [syncing, setSyncing] = useState(false);
  const [resetting, setResetting] = useState(false);

  const primaryDevice = devices[0] || null;
  const riskScore = currentSession.lastRiskScore ?? lastEvaluation?.riskScore ?? 0;
  const filteredEvents = liveEvents.filter((evt) => {
    if (eventFilter === 'all') return true;
    return evt.outcome === eventFilter;
  });

  const deniedCount = liveEvents.filter((e) => e.outcome === 'deny').length;
  const challengeCount = liveEvents.filter((e) => e.outcome === 'challenge').length;

  async function handleSyncCloud() {
    setSyncing(true);
    try {
      await onSyncFirestore();
    } finally {
      setSyncing(false);
    }
  }

  async function handleReset() {
    setResetting(true);
    try {
      await onResetBaseline();
    } finally {
      setResetting(false);
    }
  }

  function outcomeBadge(outcome?: ZeroGateLiveEvent['outcome']) {
    if (outcome === 'deny') return 'text-red-800 border-red-200 bg-red-50';
    if (outcome === 'challenge') return 'text-amber-800 border-amber-300 bg-amber-50';
    return 'text-teal-800 border-teal-200 bg-teal-50';
  }

  return (
    <div className="space-y-6">
      {/* Top Executive Posture KPI Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Session Trust &amp; Risk</span>
            <ShieldCheck className="w-4 h-4 text-teal-700" aria-hidden="true" />
          </div>
          <p className="text-xl font-mono font-bold tabular-nums text-slate-900">
            {riskScore}/100 Risk
          </p>
          <p className="text-xs text-slate-500 truncate">
            {currentSession.stepUpRequired
              ? 'Step-Up MFA Pending'
              : `AMR: ${currentSession.authMethods.join(' + ')}`}
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Primary Endpoint Posture</span>
            <Laptop className="w-4 h-4 text-slate-700" aria-hidden="true" />
          </div>
          <p className="text-xl font-mono font-bold tabular-nums text-slate-900">
            {primaryDevice ? `${primaryDevice.postureScore}/100` : 'No Device'}
          </p>
          <p className="text-xs text-slate-500 capitalize truncate">
            {primaryDevice
              ? `${primaryDevice.trustLevel} · ${primaryDevice.name}`
              : 'Register endpoint in Device & Posture'}
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Tamper-Evident Audit Chain</span>
            <ScrollText className="w-4 h-4 text-teal-700" aria-hidden="true" />
          </div>
          <p className="text-xl font-mono font-bold tabular-nums text-slate-900">
            {auditChain.totalRecords} Events
          </p>
          <p className={`text-xs font-medium ${auditChain.valid ? 'text-green-700' : 'text-red-700'}`}>
            {auditChain.valid ? 'SHA-256 Chain Verified' : 'Chain Integrity Alert'}
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Live Telemetry Stream</span>
            <Radio
              className={`w-4 h-4 ${
                streamStatus === 'live'
                  ? 'text-green-600'
                  : streamStatus === 'connecting'
                    ? 'text-amber-600'
                    : 'text-red-600'
              }`}
              aria-hidden="true"
            />
          </div>
          <p className="text-xl font-mono font-bold tabular-nums text-slate-900 capitalize">
            {streamStatus}
          </p>
          <p className="text-xs text-slate-500">
            {deniedCount} denied · {challengeCount} step-up in buffer
          </p>
        </div>
      </section>

      {/* Main Split: Live Event Stream + Persistence / Quick Actions */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Live Zero Trust Event Stream */}
        <section className="xl:col-span-8 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
            <div>
              <h2 className="font-display text-sm font-semibold text-slate-900 flex items-center gap-2">
                <Activity className="w-4 h-4 text-teal-700" aria-hidden="true" />
                Continuous Verification &amp; Live Event Stream
              </h2>
              <p className="text-xs text-slate-500">
                Real-time Server-Sent Events (SSE) for PEP evaluations, posture drift, alerts, and instant session revocation
              </p>
            </div>

            <select
              aria-label="Filter live events"
              value={eventFilter}
              onChange={(e) => setEventFilter(e.target.value as typeof eventFilter)}
              className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg bg-white text-slate-800"
            >
              <option value="all">All Events ({liveEvents.length})</option>
              <option value="deny">Denied ({deniedCount})</option>
              <option value="challenge">Challenge ({challengeCount})</option>
              <option value="allow">Allowed</option>
            </select>
          </div>

          {filteredEvents.length === 0 ? (
            <p className="text-xs text-slate-500 py-8 text-center">
              Waiting for Zero Trust telemetry events...
            </p>
          ) : (
            <div className="divide-y divide-slate-100 max-h-[420px] overflow-y-auto pr-1">
              {filteredEvents.map((evt) => (
                <div key={evt.id} className="py-3 first:pt-0 last:pb-0 flex items-start justify-between gap-3">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`font-mono text-[10px] font-semibold uppercase px-1.5 py-0.5 border rounded ${outcomeBadge(evt.outcome)}`}
                      >
                        {evt.outcome || evt.type}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500 uppercase">
                        {evt.type.replace('_', ' ')}
                      </span>
                      {typeof evt.riskScore === 'number' && (
                        <span className="font-mono text-[11px] text-slate-600">
                          Risk {evt.riskScore}/100
                        </span>
                      )}
                    </div>
                    <p className="text-xs font-semibold text-slate-900">{evt.title}</p>
                    <p className="text-xs text-slate-600 break-words">{evt.detail}</p>
                  </div>
                  <span className="font-mono text-[11px] text-slate-400 whitespace-nowrap shrink-0">
                    {new Date(evt.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Persistence, Cloud Sync & Control Matrix */}
        <div className="xl:col-span-4 space-y-6">
          <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="border-b border-slate-100 pb-3">
              <h2 className="font-display text-sm font-semibold text-slate-900 flex items-center gap-2">
                <Database className="w-4 h-4 text-slate-700" aria-hidden="true" />
                Persistence &amp; Cloud Sync
              </h2>
              <p className="text-xs text-slate-500">
                Server snapshot durability and Cloud Firestore telemetry mirror
              </p>
            </div>

            <div className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-500">Durable Server Store</span>
                <span className="font-mono font-semibold text-green-700">
                  {persistence?.durableStoreEnabled ? 'Active' : 'Memory Only'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-500">Persisted Records</span>
                <span className="font-mono text-slate-800 tabular-nums">
                  {persistence?.totalPersistedAudits ?? auditChain.totalRecords} audits · {persistence?.totalPersistedAlerts ?? 0} alerts
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-500">Last Snapshot Saved</span>
                <span className="font-mono text-slate-700">
                  {persistence?.lastSavedAt ? new Date(persistence.lastSavedAt).toLocaleTimeString() : 'Live'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-500">Cloud Firestore Mirror</span>
                <span className="font-mono text-slate-800">
                  {user.authProvider === 'google'
                    ? firestoreSync
                      ? `${firestoreSync.syncedDocs} docs`
                      : 'Ready'
                    : 'Google SSO only'}
                </span>
              </div>
            </div>

            {firestoreSync && (
              <p className="text-[11px] text-slate-500 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2">
                {firestoreSync.detail}
              </p>
            )}

            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                disabled={syncing}
                onClick={handleSyncCloud}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg disabled:opacity-50"
              >
                <Cloud className="w-3.5 h-3.5 text-teal-700" aria-hidden="true" />
                {syncing ? 'Syncing...' : 'Sync to Firestore'}
              </button>

              {user.role === 'admin' && (
                <button
                  type="button"
                  disabled={resetting}
                  onClick={handleReset}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-amber-900 bg-amber-50 border border-amber-300 hover:bg-amber-100 rounded-lg disabled:opacity-50"
                >
                  <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                  {resetting ? 'Resetting...' : 'Reset Baseline'}
                </button>
              )}
            </div>
          </section>

          <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
            <div className="border-b border-slate-100 pb-2.5">
              <h2 className="font-display text-sm font-semibold text-slate-900">
                Zero Trust Command Shortcuts
              </h2>
              <p className="text-xs text-slate-500">
                {policies.filter((p) => p.enabled).length}/{policies.length} active Zero Trust policies enforcing
              </p>
            </div>

            <div className="grid grid-cols-1 gap-2">
              <button
                type="button"
                onClick={() => onJumpSection('analytics')}
                className="flex items-center justify-between px-3 py-2.5 text-xs font-medium text-slate-800 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg"
              >
                <span className="flex items-center gap-2">
                  <BarChart3 className="w-4 h-4 text-teal-700" aria-hidden="true" />
                  Analytics, Violations &amp; Trust Trends
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() => onJumpSection('portal')}
                className="flex items-center justify-between px-3 py-2.5 text-xs font-medium text-slate-800 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg"
              >
                <span className="flex items-center gap-2">
                  <AppWindow className="w-4 h-4 text-teal-700" aria-hidden="true" />
                  App Portal &amp; Encrypted Tunnel
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() => onJumpSection('policies')}
                className="flex items-center justify-between px-3 py-2.5 text-xs font-medium text-slate-800 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg"
              >
                <span className="flex items-center gap-2">
                  <SlidersHorizontal className="w-4 h-4 text-slate-700" aria-hidden="true" />
                  Policies, PEP &amp; AI Policy Builder
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() => onJumpSection('secops')}
                className="flex items-center justify-between px-3 py-2.5 text-xs font-medium text-slate-800 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg"
              >
                <span className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-red-700" aria-hidden="true" />
                  {user.role === 'admin' ? 'SecOps & AI Incident Triage' : 'Alerts & Traffic DLP'}
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
              </button>

              {user.role === 'admin' && (
                <button
                  type="button"
                  onClick={() => onJumpSection('simulator')}
                  className="flex items-center justify-between px-3 py-2.5 text-xs font-medium text-slate-800 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg"
                >
                  <span className="flex items-center gap-2">
                    <Siren className="w-4 h-4 text-amber-700" aria-hidden="true" />
                    Live Attack Simulator
                  </span>
                  <ArrowRight className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                </button>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
