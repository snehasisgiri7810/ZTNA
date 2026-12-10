import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Flame,
  Globe,
  Laptop,
  Lock,
  Play,
  RotateCcw,
  ScanSearch,
  ShieldAlert,
  Square,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  AttackScenarioType,
  AttackSimulatorTargetSnapshot,
  AttackTravelConfig,
  DevicePosture,
  UserRole,
} from '../../shared/types';

interface AttackSimulatorPanelProps {
  onJumpSecOps: () => void;
  onRefreshWorkspace: () => Promise<void>;
  onError: (msg: string) => void;
}

interface TargetOption {
  email: string;
  displayName: string;
  role: UserRole;
  department: string;
}

type TravelPresetKey = 'ru_tor' | 'kp_embargo' | 'de_offhours';

const TRAVEL_PRESETS: Record<TravelPresetKey, { label: string; config: AttackTravelConfig }> = {
  ru_tor: {
    label: 'US -> RU · Moscow (Tor Exit, 03:00 UTC)',
    config: {
      fromCountry: 'US',
      toCountry: 'RU',
      city: 'Moscow',
      ipAddress: '185.220.101.99',
      isTorOrVpn: true,
      hourUtc: 3,
    },
  },
  kp_embargo: {
    label: 'US -> KP · Pyongyang (Embargoed GeoIP, 02:00 UTC)',
    config: {
      fromCountry: 'US',
      toCountry: 'KP',
      city: 'Pyongyang',
      ipAddress: '175.45.176.8',
      isTorOrVpn: false,
      hourUtc: 2,
    },
  },
  de_offhours: {
    label: 'US -> DE · Berlin (New Location + Tor, 04:00 UTC)',
    config: {
      fromCountry: 'US',
      toCountry: 'DE',
      city: 'Berlin',
      ipAddress: '185.220.102.240',
      isTorOrVpn: true,
      hourUtc: 4,
    },
  },
};

type ChainStageKey = 'risky_device' | 'impossible_travel' | 'brute_force' | 'dlp_exfiltration';

const CHAIN_STAGE_LABELS: Array<{ key: ChainStageKey; label: string }> = [
  { key: 'risky_device', label: '1. Risky Device Posture' },
  { key: 'impossible_travel', label: '2. Impossible Travel + Tor' },
  { key: 'brute_force', label: '3. 5x Brute-Force Lockout' },
  { key: 'dlp_exfiltration', label: '4. DLP Egress Probe' },
];

export function AttackSimulatorPanel({
  onJumpSecOps,
  onRefreshWorkspace,
  onError,
}: AttackSimulatorPanelProps) {
  const [targets, setTargets] = useState<TargetOption[]>([
    {
      email: 'elena.employee@zerogate.io',
      displayName: 'Elena Rostova',
      role: 'employee',
      department: 'Platform Engineering',
    },
    {
      email: 'carlos.contractor@zerogate.io',
      displayName: 'Carlos Mendez',
      role: 'contractor',
      department: 'External Audit Partner',
    },
  ]);
  const [targetEmail, setTargetEmail] = useState('elena.employee@zerogate.io');
  const [snapshot, setSnapshot] = useState<AttackSimulatorTargetSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [liveSyncEnabled, setLiveSyncEnabled] = useState(true);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [feedTab, setFeedTab] = useState<'alerts' | 'audits'>('alerts');

  // Configurable risky posture anomaly toggles
  const [disableDiskEncryption, setDisableDiskEncryption] = useState(true);
  const [disableAntivirus, setDisableAntivirus] = useState(true);
  const [criticalOutdatedPatch, setCriticalOutdatedPatch] = useState(true);
  const [markUnmanaged, setMarkUnmanaged] = useState(false);

  // Configurable impossible travel preset
  const [travelPreset, setTravelPreset] = useState<TravelPresetKey>('ru_tor');

  // Live progressive attack chain runner state
  const [chainRunning, setChainRunning] = useState(false);
  const [chainStageIndex, setChainStageIndex] = useState<number | null>(null);
  const [lastOutcomeSummary, setLastOutcomeSummary] = useState<string | null>(null);
  const chainCancelledRef = useRef(false);
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;

  const loadTargetState = useCallback(
    async (emailOverride?: string, silent = false) => {
      const target = emailOverride ?? targetEmail;
      if (!silent) setLoading(true);
      try {
        const res = await api.getAttackSimulatorTarget(target);
        if (res.targets.length > 0) {
          setTargets(res.targets);
        }
        setSnapshot(res.snapshot);
      } catch (err) {
        if (!silent) {
          onErrorRef.current(err instanceof Error ? err.message : 'Failed to load Attack Simulator telemetry.');
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [targetEmail],
  );

  useEffect(() => {
    loadTargetState(targetEmail, false);
  }, [targetEmail, loadTargetState]);

  useEffect(() => {
    const clock = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(clock);
  }, []);

  useEffect(() => {
    if (!liveSyncEnabled) return;
    const poller = setInterval(() => {
      loadTargetState(targetEmail, true);
    }, 2500);
    return () => clearInterval(poller);
  }, [liveSyncEnabled, targetEmail, loadTargetState]);

  function buildDevicePatch(): Partial<DevicePosture> {
    return {
      diskEncrypted: !disableDiskEncryption,
      antivirusActive: !disableAntivirus,
      antivirusUpdated: !disableAntivirus,
      patchLevel: criticalOutdatedPatch ? 'critical_outdated' : 'current',
      ...(markUnmanaged ? { managedDevice: false } : {}),
    };
  }

  async function triggerScenario(scenario: AttackScenarioType) {
    setBusyAction(scenario);
    try {
      const res = await api.runAttackSimulation({
        scenario,
        targetEmail,
        devicePatch: scenario === 'risky_device' ? buildDevicePatch() : undefined,
        travelConfig: scenario === 'impossible_travel' ? TRAVEL_PRESETS[travelPreset].config : undefined,
      });
      if (res.simulation.targetSnapshot) {
        setSnapshot(res.simulation.targetSnapshot);
      } else {
        await loadTargetState(targetEmail, true);
      }
      setLastOutcomeSummary(res.simulation.summary);
      await onRefreshWorkspace();
    } catch (err) {
      onErrorRef.current(err instanceof Error ? err.message : 'Attack simulation trigger failed.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleResetBaseline() {
    chainCancelledRef.current = true;
    setChainRunning(false);
    setChainStageIndex(null);
    setBusyAction('reset');
    try {
      const res = await api.resetAttackSimulatorTarget(targetEmail);
      setSnapshot(res.snapshot);
      setLastOutcomeSummary(res.message);
      await onRefreshWorkspace();
    } catch (err) {
      onErrorRef.current(err instanceof Error ? err.message : 'Failed to restore baseline state.');
    } finally {
      setBusyAction(null);
    }
  }

  async function waitStep(ms: number) {
    await new Promise((resolve) => setTimeout(resolve, ms));
  }

  async function handleRunProgressiveChain() {
    chainCancelledRef.current = false;
    setChainRunning(true);
    setBusyAction('full_chain');
    setLastOutcomeSummary('Starting real-time progressive attack chain...');

    try {
      // Stage 1: Risky Device Posture
      setChainStageIndex(0);
      const step1 = await api.runAttackSimulation({
        scenario: 'risky_device',
        targetEmail,
        devicePatch: buildDevicePatch(),
      });
      if (step1.simulation.targetSnapshot) setSnapshot(step1.simulation.targetSnapshot);
      setLastOutcomeSummary(step1.simulation.summary);
      if (chainCancelledRef.current) return;
      await waitStep(500);

      // Stage 2: Impossible Travel + Tor
      setChainStageIndex(1);
      const step2 = await api.runAttackSimulation({
        scenario: 'impossible_travel',
        targetEmail,
        travelConfig: TRAVEL_PRESETS[travelPreset].config,
      });
      if (step2.simulation.targetSnapshot) setSnapshot(step2.simulation.targetSnapshot);
      setLastOutcomeSummary(step2.simulation.summary);
      if (chainCancelledRef.current) return;
      await waitStep(500);

      // Stage 3: Incremental Failed Logins up to 5/5 lockout
      setChainStageIndex(2);
      const currentAttempts = step2.simulation.targetSnapshot?.user.failedLoginAttempts ?? 0;
      const needed = Math.max(1, 5 - currentAttempts);
      for (let i = 0; i < needed; i++) {
        if (chainCancelledRef.current) return;
        const attemptRes = await api.runAttackSimulation({
          scenario: 'brute_force_attempt',
          targetEmail,
        });
        if (attemptRes.simulation.targetSnapshot) setSnapshot(attemptRes.simulation.targetSnapshot);
        setLastOutcomeSummary(attemptRes.simulation.summary);
        if (i < needed - 1) {
          await waitStep(320);
        }
      }
      if (chainCancelledRef.current) return;
      await waitStep(500);

      // Stage 4: DLP Egress Probe
      setChainStageIndex(3);
      const step4 = await api.runAttackSimulation({
        scenario: 'dlp_exfiltration',
        targetEmail,
      });
      if (step4.simulation.targetSnapshot) setSnapshot(step4.simulation.targetSnapshot);
      setLastOutcomeSummary(
        `Completed 4-stage live attack chain targeting ${targetEmail}: posture compromised, travel flagged, account locked, and DLP blocked egress.`,
      );
      await onRefreshWorkspace();
    } catch (err) {
      onErrorRef.current(err instanceof Error ? err.message : 'Progressive attack chain interrupted.');
    } finally {
      setChainRunning(false);
      setBusyAction(null);
    }
  }

  function stopProgressiveChain() {
    chainCancelledRef.current = true;
    setChainRunning(false);
    setBusyAction(null);
    setLastOutcomeSummary('Progressive attack chain stopped by operator.');
  }

  const targetUser = snapshot?.user;
  const targetDevice = snapshot?.device;
  const targetSession = snapshot?.activeSession;
  const lockRemainingSec =
    targetUser?.lockedUntil && targetUser.lockedUntil > nowMs
      ? Math.ceil((targetUser.lockedUntil - nowMs) / 1000)
      : 0;

  const postureScore = targetDevice?.postureScore ?? 0;
  const riskScore = targetSession?.lastRiskScore ?? (lockRemainingSec > 0 ? 90 : 0);

  function decisionBadgeClass(decision: 'allow' | 'require_mfa' | 'deny') {
    if (decision === 'allow') return 'text-green-800 border-green-300 bg-green-50';
    if (decision === 'require_mfa') return 'text-amber-800 border-amber-300 bg-amber-50';
    return 'text-red-800 border-red-300 bg-red-50';
  }

  function severityTextClass(severity: string) {
    if (severity === 'critical' || severity === 'high') return 'text-red-700';
    if (severity === 'medium') return 'text-amber-800';
    return 'text-slate-700';
  }

  return (
    <div className="space-y-6">
      {/* Control Toolbar */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-100 pb-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-display text-sm sm:text-base font-semibold text-slate-900">
                Interactive Attack Simulator
              </h2>
              <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
                SIMULATED
              </span>
            </div>
            <p className="text-xs text-slate-500">
              Inject risky endpoint posture, impossible travel anomalies, and repeated failed logins in real time to verify Zero Trust enforcement
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <label htmlFor="attack-sim-target" className="text-xs font-medium text-slate-600">
              Target Persona
            </label>
            <select
              id="attack-sim-target"
              disabled={chainRunning}
              value={targetEmail}
              onChange={(e) => {
                setChainStageIndex(null);
                setLastOutcomeSummary(null);
                setTargetEmail(e.target.value);
              }}
              className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white text-slate-900"
            >
              {targets.map((t) => (
                <option key={t.email} value={t.email}>
                  {t.displayName} ({t.role})
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => setLiveSyncEnabled((prev) => !prev)}
              aria-pressed={liveSyncEnabled}
              className={`px-3 py-2 text-xs font-medium border rounded-lg transition-colors whitespace-nowrap ${
                liveSyncEnabled
                  ? 'border-teal-300 bg-teal-50 text-teal-900'
                  : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              {liveSyncEnabled ? 'Live Telemetry: On (2.5s)' : 'Live Telemetry: Paused'}
            </button>

            <button
              type="button"
              disabled={busyAction !== null && !chainRunning}
              onClick={handleResetBaseline}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 border border-slate-200 rounded-lg transition-colors whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              Restore Baseline
            </button>

            {chainRunning ? (
              <button
                type="button"
                onClick={stopProgressiveChain}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap"
              >
                <Square className="w-3.5 h-3.5" aria-hidden="true" />
                Stop Chain
              </button>
            ) : (
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={handleRunProgressiveChain}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-red-700 hover:bg-red-800 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap"
              >
                <Flame className="w-3.5 h-3.5" aria-hidden="true" />
                Run Real-Time Attack Chain
              </button>
            )}
          </div>
        </div>

        {/* Progressive Chain Step Bar */}
        {(chainRunning || chainStageIndex !== null) && (
          <div className="space-y-2">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
              {CHAIN_STAGE_LABELS.map((stage, idx) => {
                const completed = chainStageIndex !== null && (chainStageIndex > idx || (!chainRunning && chainStageIndex >= idx));
                const active = chainRunning && chainStageIndex === idx;
                return (
                  <div
                    key={stage.key}
                    className={`px-3 py-2 rounded-lg border text-xs flex items-center justify-between gap-2 ${
                      active
                        ? 'border-red-300 bg-red-50 text-red-900 font-semibold'
                        : completed
                          ? 'border-slate-300 bg-slate-100 text-slate-900 font-medium'
                          : 'border-slate-200 bg-white text-slate-500'
                    }`}
                  >
                    <span className="truncate">{stage.label}</span>
                    <span className="font-mono text-[11px] shrink-0">
                      {active ? 'Running' : completed ? 'Triggered' : 'Queued'}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {lastOutcomeSummary && (
          <div
            role="status"
            className="px-3.5 py-2.5 rounded-lg bg-slate-900 text-slate-100 text-xs flex flex-wrap items-center justify-between gap-2"
          >
            <span className="font-medium">{lastOutcomeSummary}</span>
            <span className="font-mono text-slate-400">Target: {targetEmail}</span>
          </div>
        )}
      </section>

      {/* Live Target Telemetry Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Target Device Posture</span>
            <Laptop className="w-4 h-4 text-slate-600" aria-hidden="true" />
          </div>
          {loading || !targetDevice ? (
            <p className="text-sm font-mono text-slate-400">Loading...</p>
          ) : (
            <>
              <div className="flex items-baseline justify-between gap-2">
                <p
                  data-testid="sim-posture-score"
                  className={`text-xl font-mono font-bold tabular-nums ${
                    postureScore < 50
                      ? 'text-red-700'
                      : postureScore < 80
                        ? 'text-amber-700'
                        : 'text-green-700'
                  }`}
                >
                  {postureScore}/100
                </p>
                <span className="text-xs font-semibold capitalize text-slate-700">
                  {targetDevice.trustLevel}
                </span>
              </div>
              <p className="text-xs text-slate-500">
                {targetDevice.posture.diskEncrypted ? 'Encrypted' : 'Unencrypted'} · AV{' '}
                {targetDevice.posture.antivirusActive ? 'On' : 'Off'} ·{' '}
                {targetDevice.posture.patchLevel === 'current'
                  ? 'Current'
                  : targetDevice.posture.patchLevel === 'behind_30d'
                    ? 'Behind 30d'
                    : 'Outdated'}
              </p>
            </>
          )}
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Auth &amp; Lockout Guard</span>
            <Lock className="w-4 h-4 text-slate-600" aria-hidden="true" />
          </div>
          {loading || !targetUser ? (
            <p className="text-sm font-mono text-slate-400">Loading...</p>
          ) : (
            <>
              <div className="flex items-baseline justify-between gap-2">
                <p
                  data-testid="sim-failed-logins"
                  className={`text-xl font-mono font-bold tabular-nums ${
                    lockRemainingSec > 0
                      ? 'text-red-700'
                      : targetUser.failedLoginAttempts >= 3
                        ? 'text-amber-700'
                        : 'text-slate-900'
                  }`}
                >
                  {targetUser.failedLoginAttempts}/5
                </p>
                <span
                  data-testid="sim-lockout-status"
                  className={`text-xs font-semibold ${
                    lockRemainingSec > 0 ? 'text-red-700' : 'text-green-700'
                  }`}
                >
                  {lockRemainingSec > 0 ? `Locked (${lockRemainingSec}s)` : 'Unlocked'}
                </span>
              </div>
              <p className="text-xs text-slate-500">
                Brute-force alert at 3/5 · 60s lockout at 5/5
              </p>
            </>
          )}
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Context &amp; GeoIP Velocity</span>
            <Globe className="w-4 h-4 text-slate-600" aria-hidden="true" />
          </div>
          {loading || !snapshot ? (
            <p className="text-sm font-mono text-slate-400">Loading...</p>
          ) : (
            <>
              <div className="flex items-baseline justify-between gap-2">
                <p
                  data-testid="sim-geo-context"
                  className={`text-xl font-mono font-bold tabular-nums ${
                    snapshot.activeContext.isTorOrVpn || snapshot.activeContext.country !== 'US'
                      ? 'text-red-700'
                      : 'text-slate-900'
                  }`}
                >
                  {snapshot.activeContext.country} · {snapshot.activeContext.city}
                </p>
                <span className="text-xs font-mono text-slate-600">
                  {snapshot.activeContext.isTorOrVpn ? 'Tor/VPN' : 'Direct'}
                </span>
              </div>
              <p className="text-xs font-mono text-slate-500 truncate">
                IP {snapshot.activeContext.ipAddress} · UTC {String(snapshot.activeContext.hourUtc).padStart(2, '0')}:00
              </p>
            </>
          )}
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Target Session &amp; Risk</span>
            <Activity className="w-4 h-4 text-slate-600" aria-hidden="true" />
          </div>
          {loading || !snapshot ? (
            <p className="text-sm font-mono text-slate-400">Loading...</p>
          ) : (
            <>
              <div className="flex items-baseline justify-between gap-2">
                <p
                  data-testid="sim-risk-score"
                  className={`text-xl font-mono font-bold tabular-nums ${
                    riskScore >= 70
                      ? 'text-red-700'
                      : riskScore >= 35
                        ? 'text-amber-700'
                        : 'text-green-700'
                  }`}
                >
                  {riskScore}/100
                </p>
                <span
                  data-testid="sim-session-status"
                  className={`text-xs font-semibold capitalize ${
                    targetSession?.status === 'active'
                      ? 'text-green-700'
                      : targetSession?.status === 'revoked'
                        ? 'text-red-700'
                        : 'text-slate-500'
                  }`}
                >
                  {targetSession ? targetSession.status : 'No session'}
                </span>
              </div>
              <p className="text-xs text-slate-500 truncate">
                {targetSession?.revokeReason || 'Continuous verification active'}
              </p>
            </>
          )}
        </div>
      </section>

      {/* Main Split: Anomaly Controls + Live PEP & Telemetry Feed */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Real-Time Anomaly Injectors */}
        <section className="xl:col-span-6 bg-white border border-slate-200 rounded-xl p-5 divide-y divide-slate-200">
          <div className="pb-4">
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Real-Time Anomaly Injectors
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Trigger individual threat vectors against the live Policy Enforcement Point and Identity Provider
            </p>
          </div>

          {/* 01. Risky Device Posture */}
          <div className="py-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="text-xs font-semibold text-slate-900">01. Risky Device Posture Compromise</p>
                <p className="text-xs text-slate-500">
                  Degrade simulated endpoint agent health and trigger dynamic PEP evaluation
                </p>
              </div>
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => triggerScenario('risky_device')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap"
              >
                <Play className="w-3 h-3" aria-hidden="true" />
                {busyAction === 'risky_device' ? 'Injecting...' : 'Trigger Risky Device'}
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs text-slate-700">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={disableDiskEncryption}
                  onChange={(e) => setDisableDiskEncryption(e.target.checked)}
                />
                <span>Disable Disk Encryption (-30)</span>
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={disableAntivirus}
                  onChange={(e) => setDisableAntivirus(e.target.checked)}
                />
                <span>Disable Endpoint Antivirus (-30)</span>
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={criticalOutdatedPatch}
                  onChange={(e) => setCriticalOutdatedPatch(e.target.checked)}
                />
                <span>Critical Outdated Patches (-25)</span>
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={markUnmanaged}
                  onChange={(e) => setMarkUnmanaged(e.target.checked)}
                />
                <span>Mark Endpoint Unmanaged (-10)</span>
              </label>
            </div>
          </div>

          {/* 02. Impossible Travel & Context Anomaly */}
          <div className="py-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="text-xs font-semibold text-slate-900">02. Impossible Travel &amp; Context Anomaly</p>
                <p className="text-xs text-slate-500">
                  Simulate rapid cross-continent velocity shift within 5 minutes + simulated firewall match
                </p>
              </div>
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => triggerScenario('impossible_travel')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap"
              >
                <AlertTriangle className="w-3 h-3" aria-hidden="true" />
                {busyAction === 'impossible_travel' ? 'Simulating...' : 'Trigger Impossible Travel'}
              </button>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center gap-2">
              <label htmlFor="sim-travel-preset" className="text-xs text-slate-600 shrink-0">
                GeoIP Vector
              </label>
              <select
                id="sim-travel-preset"
                value={travelPreset}
                onChange={(e) => setTravelPreset(e.target.value as TravelPresetKey)}
                className="flex-1 px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg bg-white text-slate-900"
              >
                {Object.entries(TRAVEL_PRESETS).map(([key, item]) => (
                  <option key={key} value={key}>
                    {item.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* 03. Failed Login Brute Force */}
          <div className="py-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="text-xs font-semibold text-slate-900">03. Failed Login Brute-Force Anomaly</p>
                <p className="text-xs text-slate-500">
                  Step single failed attempts to watch warning alert (3/5) and lockout (5/5) trigger live
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={busyAction !== null || lockRemainingSec > 0}
                onClick={() => triggerScenario('brute_force_attempt')}
                className="px-3 py-1.5 text-xs font-semibold text-slate-900 bg-slate-100 hover:bg-slate-200 border border-slate-300 rounded-lg disabled:opacity-50 whitespace-nowrap"
              >
                Step +1 Failed Login
              </button>
              <button
                type="button"
                disabled={busyAction !== null || lockRemainingSec > 0}
                onClick={() => triggerScenario('brute_force')}
                className="px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap"
              >
                {busyAction === 'brute_force' ? 'Triggering...' : 'Trigger 5x Brute-Force Burst'}
              </button>
            </div>
          </div>

          {/* 04. DLP Exfiltration Probe */}
          <div className="pt-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-xs font-semibold text-slate-900">04. DLP Proxy Egress Exfiltration</p>
              <p className="text-xs text-slate-500">
                Simulate outbound payload carrying SSN and AWS IAM credential patterns
              </p>
            </div>
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => triggerScenario('dlp_exfiltration')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-900 bg-slate-100 hover:bg-slate-200 border border-slate-300 rounded-lg disabled:opacity-50 whitespace-nowrap"
            >
              <ScanSearch className="w-3.5 h-3.5" aria-hidden="true" />
              Trigger DLP Probe
            </button>
          </div>
        </section>

        {/* Right: Live PEP Verdicts + Live Alert / Audit Stream */}
        <div className="xl:col-span-6 space-y-6">
          {/* Live Micro-Segmented PEP Access Matrix */}
          <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <div>
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Live Policy Enforcement Point Verdicts
                </h3>
                <p className="text-xs text-slate-500">
                  Real-time micro-segmented access state for {targetUser?.displayName || targetEmail}
                </p>
              </div>
              <span className="text-xs font-mono text-slate-500 tabular-nums">
                {snapshot?.pepVerdicts.filter((v) => v.decision === 'allow').length ?? 0}/3 Allowed
              </span>
            </div>

            {!snapshot ? (
              <p className="text-xs text-slate-500 py-4">Loading policy evaluation matrix...</p>
            ) : (
              <div className="divide-y divide-slate-100">
                {snapshot.pepVerdicts.map((verdict) => (
                  <div key={verdict.appId} className="py-3 first:pt-0 last:pb-0 flex items-start justify-between gap-4">
                    <div className="min-w-0 space-y-0.5">
                      <p className="text-xs font-semibold text-slate-900">{verdict.appName}</p>
                      <p className="text-xs text-slate-600">{verdict.reason}</p>
                    </div>
                    <div className="text-right shrink-0 space-y-1">
                      <span
                        data-testid={`sim-pep-${verdict.appId}`}
                        className={`inline-block font-mono text-[11px] font-semibold uppercase px-2 py-0.5 border rounded ${decisionBadgeClass(
                          verdict.decision,
                        )}`}
                      >
                        {verdict.decision.replace('_', ' ')}
                      </span>
                      <p className="font-mono text-[11px] tabular-nums text-slate-500">
                        Risk {verdict.riskScore}/100
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Live Threat Alerts & Audit Events */}
          <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
                <button
                  type="button"
                  onClick={() => setFeedTab('alerts')}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    feedTab === 'alerts'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Target Alerts ({snapshot?.recentAlerts.length ?? 0})
                </button>
                <button
                  type="button"
                  onClick={() => setFeedTab('audits')}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    feedTab === 'audits'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Audit Events ({snapshot?.recentAudits.length ?? 0})
                </button>
              </div>

              <button
                type="button"
                onClick={onJumpSecOps}
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-teal-800 hover:text-teal-900 underline whitespace-nowrap"
              >
                <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                Open SecOps &amp; SIEM
              </button>
            </div>

            {feedTab === 'alerts' ? (
              !snapshot || snapshot.recentAlerts.length === 0 ? (
                <p className="text-xs text-slate-500 py-4">
                  No threat alerts recorded for {targetEmail}. Trigger an anomaly on the left to observe real-time detection.
                </p>
              ) : (
                <div className="divide-y divide-slate-100 max-h-80 overflow-y-auto pr-1">
                  {snapshot.recentAlerts.map((alert) => (
                    <div key={alert.id} className="py-2.5 first:pt-0 last:pb-0 space-y-0.5">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span className={`font-semibold uppercase font-mono text-[11px] ${severityTextClass(alert.severity)}`}>
                          {alert.severity} · {alert.category.replace('_', ' ')}
                        </span>
                        <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                          {new Date(alert.detectedAt).toLocaleTimeString()}
                        </span>
                      </div>
                      <p className="text-xs font-semibold text-slate-900">{alert.title}</p>
                      <p className="text-xs text-slate-600">{alert.detail}</p>
                    </div>
                  ))}
                </div>
              )
            ) : !snapshot || snapshot.recentAudits.length === 0 ? (
              <p className="text-xs text-slate-500 py-4">No audit events recorded for this target yet.</p>
            ) : (
              <div className="divide-y divide-slate-100 max-h-80 overflow-y-auto pr-1">
                {snapshot.recentAudits.map((evt) => (
                  <div key={evt.id} className="py-2.5 first:pt-0 last:pb-0 space-y-0.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-900">
                        #{evt.seq} · {evt.action}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                        {evt.outcome.toUpperCase()} · {new Date(evt.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                    <p className="text-slate-600">{evt.detail}</p>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
