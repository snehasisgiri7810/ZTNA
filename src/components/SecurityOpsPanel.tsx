import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  Download,
  Globe,
  ScanSearch,
  Send,
  ShieldAlert,
  ShieldBan,
  Siren,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  AiTriageBrief,
  DlpInspectionResult,
  DnsBlockRule,
  FirewallRule,
  PublicUser,
  SecOpsOverviewResponse,
  ThreatAlert,
  ZeroGateSession,
} from '../../shared/types';

export type WorkspaceJumpSection = 'identity' | 'devices' | 'policies' | 'portal' | 'simulator' | 'sessions' | 'approvals' | 'audit';

interface SecurityOpsPanelProps {
  user: PublicUser;
  currentSession: ZeroGateSession;
  onJumpSection: (section: WorkspaceJumpSection) => void;
  onRefreshWorkspace: () => Promise<void>;
  onError: (msg: string) => void;
  onStatus: (msg: string) => void;
}

export function SecurityOpsPanel({
  user,
  currentSession,
  onJumpSection,
  onRefreshWorkspace,
  onError,
  onStatus,
}: SecurityOpsPanelProps) {
  const isAdmin = user.role === 'admin';
  const [overview, setOverview] = useState<SecOpsOverviewResponse | null>(null);
  const [busy, setBusy] = useState(false);

  // Alert filter
  const [alertFilter, setAlertFilter] = useState<'all' | 'open' | 'brute_force' | 'impossible_travel' | 'dlp_violation'>('all');

  // DLP inspector
  const [dlpPayload, setDlpPayload] = useState(
    'Employee export sample: SSN 123-45-6789, AWS key AKIAIOSFODNN7EXAMPLE',
  );
  const [dlpResult, setDlpResult] = useState<DlpInspectionResult | null>(null);

  // Simulated DNS security
  const [dnsQuery, setDnsQuery] = useState('malicious-c2.example');
  const [dnsTestOutcome, setDnsTestOutcome] = useState<{ allowed: boolean; message: string } | null>(null);
  const [newDnsDomain, setNewDnsDomain] = useState('');
  const [newDnsCategory, setNewDnsCategory] = useState<DnsBlockRule['category']>('c2');

  // Simulated Firewall probe
  const [fwCountry, setFwCountry] = useState('RU');
  const [fwTor, setFwTor] = useState(true);
  const [fwTestOutcome, setFwTestOutcome] = useState<{ allowed: boolean; message: string } | null>(null);

  // SIEM export & webhook
  const [siemPreviewJson, setSiemPreviewJson] = useState<string | null>(null);
  const [webhookUrl, setWebhookUrl] = useState('https://siem.example.com/webhooks/zerogate');
  const [webhookSimulated, setWebhookSimulated] = useState(true);

  // AI SecOps Triage Copilot
  const [aiBrief, setAiBrief] = useState<AiTriageBrief | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    try {
      const data = await api.getSecOpsOverview();
      setOverview(data);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to load Security Operations data.');
    }
  }, [onError]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  async function handleRevokeLiveSession(sessionId: string) {
    setBusy(true);
    try {
      await api.revokeSession({ sessionId });
      onStatus(`Session ${sessionId.slice(0, 14)}... revoked immediately by Policy Administrator.`);
      await loadOverview();
      await onRefreshWorkspace();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to revoke session.');
    } finally {
      setBusy(false);
    }
  }

  async function handleAlertDecision(alertId: string, status: 'acknowledged' | 'resolved') {
    setBusy(true);
    try {
      await api.updateAlertStatus(alertId, status);
      onStatus(`Threat alert marked ${status}.`);
      await loadOverview();
      await onRefreshWorkspace();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to update alert status.');
    } finally {
      setBusy(false);
    }
  }

  async function handleInspectDlp(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.inspectTrafficDlp({
        payload: dlpPayload,
        source: 'ZTNA Proxy Egress Inspector',
      });
      setDlpResult(res.result);
      if (res.result.clean) {
        onStatus('DLP scan passed: no sensitive patterns matched.');
      } else {
        onStatus(`DLP blocked ${res.result.findings.length} sensitive pattern match(es) and raised an alert.`);
      }
      await loadOverview();
      await onRefreshWorkspace();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'DLP inspection failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleTestDns(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.testDnsLookup(dnsQuery);
      setDnsTestOutcome({ allowed: res.allowed, message: res.message });
      await loadOverview();
      await onRefreshWorkspace();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'DNS lookup check failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleAddDnsRule(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.addOrToggleDnsRule({ domain: newDnsDomain, category: newDnsCategory });
      setNewDnsDomain('');
      onStatus(`Added "${res.rule.domain}" to simulated DNS blocklist.`);
      await loadOverview();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to add DNS blocklist rule.');
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleDnsRule(ruleId: string) {
    setBusy(true);
    try {
      await api.addOrToggleDnsRule({ ruleId });
      await loadOverview();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to toggle DNS rule.');
    } finally {
      setBusy(false);
    }
  }

  async function handleTestFirewall() {
    setBusy(true);
    try {
      const res = await api.testFirewallPacket({
        ipAddress: fwTor ? '185.220.101.99' : '203.0.113.45',
        country: fwCountry,
        city: fwCountry === 'RU' ? 'Moscow' : 'San Francisco',
        hourUtc: 14,
        isNewLocation: fwCountry !== 'US',
        isTorOrVpn: fwTor,
      });
      setFwTestOutcome({ allowed: res.allowed, message: res.message });
      await loadOverview();
      await onRefreshWorkspace();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Firewall packet check failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleFirewallRule(ruleId: string) {
    setBusy(true);
    try {
      await api.toggleFirewallRule(ruleId);
      await loadOverview();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to toggle firewall rule.');
    } finally {
      setBusy(false);
    }
  }

  async function handleExportSiemJson(downloadFile: boolean) {
    setBusy(true);
    try {
      const bundle = await api.exportSiemJson();
      const pretty = JSON.stringify(bundle, null, 2);
      setSiemPreviewJson(pretty);
      if (downloadFile) {
        const blob = new Blob([pretty], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = `zerogate-siem-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.json`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
        onStatus('Exported SIEM JSON bundle with hash-chained audit logs and alerts.');
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to export SIEM JSON.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSendWebhook(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.dispatchSiemWebhook({
        targetUrl: webhookUrl,
        simulatedReceiver: webhookSimulated,
      });
      onStatus(res.delivery.message);
      await loadOverview();
      await onRefreshWorkspace();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'SIEM webhook dispatch failed.');
      await loadOverview();
    } finally {
      setBusy(false);
    }
  }

  async function handleMarkNotificationsRead() {
    setBusy(true);
    try {
      await api.markNotificationRead();
      await loadOverview();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to mark notifications read.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRunAiTriage(alertId?: string) {
    setAiLoading(true);
    setAiError(null);
    try {
      const res = await api.generateAiTriage(alertId);
      setAiBrief(res.brief);
      onStatus(
        `AI SecOps brief ready (${res.brief.severityAssessment.toUpperCase()}): ${res.brief.recommendedActions.length} remediation step(s).`,
      );
      await onRefreshWorkspace();
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Failed to generate AI SecOps triage brief.');
    } finally {
      setAiLoading(false);
    }
  }

  const alerts = overview?.alerts || [];
  const filteredAlerts = alerts.filter((a) => {
    if (alertFilter === 'all') return true;
    if (alertFilter === 'open') return a.status === 'open';
    return a.category === alertFilter;
  });

  const notifications = overview?.userNotifications || [];
  const unreadNotifs = notifications.filter((n) => !n.read).length;

  function severityClass(sev: ThreatAlert['severity']) {
    if (sev === 'critical') return 'text-red-800 border-red-300 bg-red-50';
    if (sev === 'high') return 'text-red-700 border-red-200 bg-red-50';
    if (sev === 'medium') return 'text-amber-800 border-amber-300 bg-amber-50';
    return 'text-slate-700 border-slate-200 bg-slate-50';
  }

  return (
    <div className="space-y-6">
      {/* Admin KPI & Fleet Summary */}
      {isAdmin && overview && (
        <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>Open Threat Alerts</span>
              <ShieldAlert className="w-4 h-4 text-red-600" aria-hidden="true" />
            </div>
            <p className="text-xl font-mono font-bold tabular-nums text-slate-900">
              {overview.fleetSummary.openAlerts}
            </p>
            <p className="text-xs text-slate-500">
              {alerts.length} total recorded alerts
            </p>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>Live Sessions &amp; Risk</span>
              <Activity className="w-4 h-4 text-teal-700" aria-hidden="true" />
            </div>
            <p className="text-xl font-mono font-bold tabular-nums text-slate-900">
              {overview.fleetSummary.activeSessions} Active · {overview.fleetSummary.averageRiskScore}/100
            </p>
            <p className="text-xs text-slate-500">Average live session risk score</p>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-1.5">
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>DLP Patterns Blocked</span>
              <ScanSearch className="w-4 h-4 text-amber-700" aria-hidden="true" />
            </div>
            <p className="text-xl font-mono font-bold tabular-nums text-slate-900">
              {overview.dlpBlockedCount}
            </p>
            <p className="text-xs text-slate-500">Sensitive egress inspections blocked</p>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>ZeroGate Fleet Controls</span>
              <ShieldBan className="w-4 h-4 text-slate-700" aria-hidden="true" />
            </div>
            <p className="text-xs font-mono text-slate-800 tabular-nums">
              {overview.fleetSummary.totalUsers} Users · {overview.fleetSummary.totalDevices} Devices ({overview.fleetSummary.untrustedDevices} Untrusted)
            </p>
            <div className="flex flex-wrap gap-1.5 pt-0.5">
              <button
                type="button"
                onClick={() => onJumpSection('approvals')}
                className="px-2 py-1 text-[11px] font-medium bg-slate-100 hover:bg-slate-200 text-slate-800 rounded"
              >
                Users ({overview.fleetSummary.pendingUsers} pending)
              </button>
              <button
                type="button"
                onClick={() => onJumpSection('devices')}
                className="px-2 py-1 text-[11px] font-medium bg-slate-100 hover:bg-slate-200 text-slate-800 rounded"
              >
                Devices
              </button>
              <button
                type="button"
                onClick={() => onJumpSection('policies')}
                className="px-2 py-1 text-[11px] font-medium bg-slate-100 hover:bg-slate-200 text-slate-800 rounded"
              >
                Policies
              </button>
            </div>
          </div>
        </section>
      )}

      {/* Admin AI Incident Triage Copilot */}
      {isAdmin && (
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
            <div className="space-y-0.5">
              <h2 className="font-display text-sm font-semibold text-slate-900 flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-teal-700" aria-hidden="true" />
                AI Incident Triage &amp; Remediation Copilot
              </h2>
              <p className="text-xs text-slate-500">
                Server-side Gemini analysis of open alerts, risky devices, live sessions, and Zero Trust policy gaps
              </p>
            </div>
            <button
              type="button"
              disabled={aiLoading}
              onClick={() => handleRunAiTriage()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
              {aiLoading ? 'Analyzing Telemetry...' : 'Analyze Fleet Posture'}
            </button>
          </div>

          {aiError && (
            <div role="alert" className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-900">
              {aiError}
            </div>
          )}

          {aiBrief ? (
            <div className="space-y-4">
              <div className="p-4 rounded-lg bg-slate-50 border border-slate-200 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className={`font-mono text-[10px] font-semibold uppercase px-1.5 py-0.5 border rounded ${severityClass(aiBrief.severityAssessment)}`}>
                      {aiBrief.severityAssessment}
                    </span>
                    <span className="text-xs font-semibold text-slate-900">{aiBrief.attackVector}</span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">
                    {aiBrief.model} · {new Date(aiBrief.generatedAt).toLocaleTimeString()}
                  </span>
                </div>
                <p className="text-xs text-slate-700 leading-relaxed">{aiBrief.executiveSummary}</p>
                {aiBrief.impactedAssets.length > 0 && (
                  <p className="text-[11px] font-mono text-slate-600">
                    Impacted: {aiBrief.impactedAssets.join(' · ')}
                  </p>
                )}
              </div>

              {aiBrief.recommendedActions.length > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {aiBrief.recommendedActions.map((act, idx) => {
                    const targetJump: WorkspaceJumpSection =
                      act.targetType === 'policy'
                        ? 'policies'
                        : act.targetType === 'device'
                          ? 'devices'
                          : act.targetType === 'session'
                            ? 'sessions'
                            : 'policies';
                    return (
                      <div key={idx} className="p-3 border border-slate-200 rounded-lg space-y-1.5 bg-white">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[10px] font-semibold uppercase px-1.5 py-0.5 border border-slate-300 bg-slate-50 text-slate-700 rounded">
                            {act.priority.replace('_', ' ')} · {act.targetType}
                          </span>
                          <button
                            type="button"
                            onClick={() => onJumpSection(targetJump)}
                            className="text-[11px] font-semibold text-teal-800 hover:underline"
                          >
                            Open {targetJump}
                          </button>
                        </div>
                        <p className="text-xs font-semibold text-slate-900">{act.action}</p>
                        <p className="text-[11px] text-slate-600">{act.rationale}</p>
                      </div>
                    );
                  })}
                </div>
              )}

              <p className="text-xs text-teal-900 bg-teal-50 border border-teal-200 rounded-lg px-3 py-2">
                <span className="font-semibold">Policy Tuning Tip:</span> {aiBrief.policyTuningTip}
              </p>
            </div>
          ) : (
            <p className="text-xs text-slate-500">
              Click <span className="font-semibold text-slate-700">Analyze Fleet Posture</span> above or click{' '}
              <span className="font-semibold text-slate-700">AI Triage</span> on any threat alert below to generate a prioritized remediation plan.
            </p>
          )}
        </section>
      )}

      {/* Admin Attack Simulator Launcher */}
      {isAdmin && (
        <section className="bg-white border border-slate-200 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Siren className="w-4 h-4 text-red-700" aria-hidden="true" />
              <h2 className="font-display text-sm font-semibold text-slate-900">
                Interactive Attack Simulator
              </h2>
              <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
                SIMULATED
              </span>
            </div>
            <p className="text-xs text-slate-500">
              Launch the dedicated real-time simulator to inject risky posture, impossible travel, and failed-login bursts and watch PEP decisions update live
            </p>
          </div>
          <button
            type="button"
            onClick={() => onJumpSection('simulator')}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <span>Open Attack Simulator</span>
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </section>
      )}

      {/* Admin Live Sessions & Revoke Now + Alerts */}
      {isAdmin && overview && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          {/* Live Sessions across all users */}
          <section className="xl:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-3 border-b border-slate-100 pb-3">
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Live Sessions &amp; Risk Scores
                </h2>
                <p className="text-xs text-slate-500">
                  Instant Policy Administrator revocation across all active identities
                </p>
              </div>
              <span className="font-mono text-xs text-slate-600 tabular-nums">
                {overview.liveSessions.filter((s) => s.status === 'active').length} active
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2 pr-3 font-medium">Identity</th>
                    <th className="py-2 pr-3 font-medium">IP / Factors</th>
                    <th className="py-2 pr-3 font-medium text-right">Risk</th>
                    <th className="py-2 pr-3 font-medium">Status</th>
                    <th className="py-2 text-right font-medium">Control</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {overview.liveSessions.map((s) => {
                    const risk = s.lastRiskScore ?? 0;
                    const isSelf = s.id === currentSession.id;
                    return (
                      <tr key={s.id} className="hover:bg-slate-50">
                        <td className="py-2.5 pr-3">
                          <p className="font-mono text-slate-900">
                            {s.userEmail}
                            {isSelf ? ' (you)' : ''}
                          </p>
                          <p className="text-[11px] text-slate-500 capitalize">{s.userRole}</p>
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-600">
                          <p>{s.ipAddress}</p>
                          <p className="text-[11px] text-slate-400">{s.authMethods.join(' + ')}</p>
                        </td>
                        <td className="py-2.5 pr-3 text-right font-mono tabular-nums font-semibold">
                          <span className={risk >= 70 ? 'text-red-700' : risk >= 35 ? 'text-amber-700' : 'text-green-700'}>
                            {risk}/100
                          </span>
                        </td>
                        <td className="py-2.5 pr-3">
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
                        <td className="py-2.5 text-right whitespace-nowrap">
                          {s.status === 'active' && !isSelf ? (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleRevokeLiveSession(s.id)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-semibold text-red-700 border border-red-200 bg-red-50 hover:bg-red-100 rounded"
                            >
                              <Trash2 className="w-3 h-3" aria-hidden="true" />
                              Revoke Now
                            </button>
                          ) : (
                            <span className="text-[11px] text-slate-400">
                              {isSelf ? 'Current' : 'Ended'}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          {/* Threat Detection Alerts */}
          <section className="xl:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Threat Detection Alerts
                </h2>
                <p className="text-xs text-slate-500">
                  Brute force, impossible travel, DLP, DNS, and perimeter anomalies
                </p>
              </div>
              <select
                aria-label="Filter threat alerts"
                value={alertFilter}
                onChange={(e) => setAlertFilter(e.target.value as typeof alertFilter)}
                className="px-2.5 py-1 text-xs border border-slate-300 rounded bg-white text-slate-800"
              >
                <option value="all">All Alerts ({alerts.length})</option>
                <option value="open">Open Only</option>
                <option value="brute_force">Brute Force</option>
                <option value="impossible_travel">Impossible Travel</option>
                <option value="dlp_violation">DLP Violations</option>
              </select>
            </div>

            {filteredAlerts.length === 0 ? (
              <p className="text-xs text-slate-500 py-4">No threat alerts match the current filter.</p>
            ) : (
              <div className="divide-y divide-slate-100 max-h-96 overflow-y-auto pr-1">
                {filteredAlerts.map((alert) => (
                  <div key={alert.id} className="py-3 first:pt-0 last:pb-0 space-y-2">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`font-mono text-[10px] font-semibold uppercase px-1.5 py-0.5 border rounded ${severityClass(alert.severity)}`}>
                            {alert.severity}
                          </span>
                          <span className="font-mono text-[11px] text-slate-500 uppercase">
                            {alert.category.replace('_', ' ')}
                          </span>
                          <span className="font-mono text-[11px] text-slate-400">
                            {new Date(alert.detectedAt).toLocaleTimeString()}
                          </span>
                        </div>
                        <p className="text-xs font-semibold text-slate-900">{alert.title}</p>
                        <p className="text-xs text-slate-600">{alert.detail}</p>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          disabled={aiLoading}
                          onClick={() => handleRunAiTriage(alert.id)}
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-800 border border-slate-300 bg-slate-50 rounded hover:bg-slate-100"
                        >
                          <Sparkles className="w-3 h-3 text-teal-700" aria-hidden="true" />
                          AI Triage
                        </button>
                        {alert.status === 'open' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleAlertDecision(alert.id, 'acknowledged')}
                            className="px-2 py-1 text-[11px] font-medium text-slate-700 border border-slate-300 rounded hover:bg-slate-50"
                          >
                            Ack
                          </button>
                        )}
                        {alert.status !== 'resolved' ? (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleAlertDecision(alert.id, 'resolved')}
                            className="px-2 py-1 text-[11px] font-semibold text-teal-800 border border-teal-300 bg-teal-50 rounded hover:bg-teal-100"
                          >
                            Resolve
                          </button>
                        ) : (
                          <span className="text-[11px] font-semibold text-green-700">Resolved</span>
                        )}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* User Security Notifications & Activity Monitor + DLP Traffic Inspection */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-3 border-b border-slate-100 pb-3">
            <div className="flex items-center gap-2">
              <Bell className="w-4 h-4 text-slate-700" aria-hidden="true" />
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Security Notifications &amp; Activity Monitor
                </h2>
                <p className="text-xs text-slate-500">
                  Real-time alerts affecting your ZeroGate identity and endpoints
                </p>
              </div>
            </div>
            {unreadNotifs > 0 && (
              <button
                type="button"
                disabled={busy}
                onClick={handleMarkNotificationsRead}
                className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded"
              >
                Mark {unreadNotifs} Read
              </button>
            )}
          </div>

          {notifications.length === 0 ? (
            <div className="py-4 flex items-center gap-2 text-xs text-slate-500">
              <CheckCircle2 className="w-4 h-4 text-green-700 shrink-0" aria-hidden="true" />
              <span>No active security warnings on your account. Continuous verification is nominal.</span>
            </div>
          ) : (
            <div className="divide-y divide-slate-100 max-h-72 overflow-y-auto pr-1">
              {notifications.map((n) => (
                <div key={n.id} className="py-2.5 first:pt-0 last:pb-0 space-y-1">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className={`font-semibold ${n.severity === 'critical' || n.severity === 'high' ? 'text-red-700' : 'text-amber-800'}`}>
                      {n.title}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">
                      {new Date(n.timestamp).toLocaleTimeString()} · {n.read ? 'Read' : 'Unread'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600">{n.message}</p>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Traffic Inspection & DLP Scanner */}
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <div className="flex items-center gap-2">
              <ScanSearch className="w-4 h-4 text-teal-700" aria-hidden="true" />
              <h2 className="font-display text-sm font-semibold text-slate-900">
                Traffic Inspection &amp; Data Loss Prevention (DLP)
              </h2>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              Server-side inspection for SSNs, Luhn payment cards, cloud API keys, private keys, and IBANs
            </p>
          </div>

          <form onSubmit={handleInspectDlp} className="space-y-3">
            <label htmlFor="dlp-payload-input" className="sr-only">
              Proxy traffic payload to inspect
            </label>
            <textarea
              id="dlp-payload-input"
              rows={3}
              value={dlpPayload}
              onChange={(e) => setDlpPayload(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-teal-700"
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => setDlpPayload('Quarterly compliance status note: no customer secrets attached.')}
                className="text-xs font-medium text-slate-600 hover:text-slate-900 underline"
              >
                Load Clean Sample
              </button>
              <button
                type="submit"
                disabled={busy || !dlpPayload.trim()}
                className="px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50"
              >
                Inspect Traffic Payload
              </button>
            </div>
          </form>

          {dlpResult && (
            <div
              className={`p-3 rounded-lg border text-xs space-y-1.5 ${
                dlpResult.clean ? 'bg-green-50 border-green-200 text-green-900' : 'bg-red-50 border-red-200 text-red-900'
              }`}
            >
              <p className="font-semibold">
                {dlpResult.clean
                  ? 'DLP Verdict: CLEAN — Traffic permitted through ZTNA proxy.'
                  : `DLP Verdict: BLOCKED — ${dlpResult.findings.length} sensitive data pattern(s) intercepted.`}
              </p>
              {dlpResult.findings.map((f) => (
                <p key={f.patternName} className="font-mono text-[11px]">
                  · {f.patternName} [{f.severity.toUpperCase()}]: {f.matchCount} match(es) ({f.maskedSample})
                </p>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* DNS Security & Firewall Integration (SIMULATED) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 border-b border-slate-100 pb-3">
            <div>
              <div className="flex items-center gap-2">
                <Globe className="w-4 h-4 text-slate-700" aria-hidden="true" />
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  DNS Security Sinkhole Blocklist
                </h2>
                <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
                  SIMULATED
                </span>
              </div>
              <p className="text-xs text-slate-500 mt-0.5">
                Inspect and block egress lookups to known C2, phishing, or exfiltration domains
              </p>
            </div>
          </div>

          <form onSubmit={handleTestDns} className="flex gap-2">
            <input
              type="text"
              aria-label="Test DNS domain"
              value={dnsQuery}
              onChange={(e) => setDnsQuery(e.target.value)}
              placeholder="domain.example"
              className="flex-1 px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg"
            />
            <button
              type="submit"
              disabled={busy || !dnsQuery.trim()}
              className="px-3 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg whitespace-nowrap"
            >
              Test DNS Lookup
            </button>
          </form>

          {dnsTestOutcome && (
            <p className={`text-xs p-2.5 rounded border ${dnsTestOutcome.allowed ? 'bg-green-50 border-green-200 text-green-900' : 'bg-red-50 border-red-200 text-red-900'}`}>
              {dnsTestOutcome.message}
            </p>
          )}

          <div className="divide-y divide-slate-100 text-xs">
            {(overview?.dnsRules || []).map((rule) => (
              <div key={rule.id} className="py-2 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="font-mono font-medium text-slate-900 truncate">{rule.domain}</p>
                  <p className="text-[11px] text-slate-500 uppercase">
                    {rule.category} · <span className="font-mono tabular-nums">{rule.hits}</span> hit(s)
                  </p>
                </div>
                {isAdmin ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleToggleDnsRule(rule.id)}
                    className={`px-2.5 py-1 text-[11px] font-semibold rounded border ${
                      rule.enabled
                        ? 'text-green-800 border-green-300 bg-green-50'
                        : 'text-slate-600 border-slate-300 bg-slate-50'
                    }`}
                  >
                    {rule.enabled ? 'Blocking' : 'Bypassed'}
                  </button>
                ) : (
                  <span className="font-mono text-[11px] text-slate-600">{rule.enabled ? 'Active' : 'Off'}</span>
                )}
              </div>
            ))}
          </div>

          {isAdmin && (
            <form onSubmit={handleAddDnsRule} className="pt-2 border-t border-slate-100 flex flex-wrap gap-2">
              <input
                type="text"
                aria-label="New blocked domain"
                value={newDnsDomain}
                onChange={(e) => setNewDnsDomain(e.target.value)}
                placeholder="bad-drop.example"
                className="flex-1 min-w-[140px] px-2.5 py-1.5 text-xs font-mono border border-slate-300 rounded-lg"
              />
              <select
                aria-label="DNS block category"
                value={newDnsCategory}
                onChange={(e) => setNewDnsCategory(e.target.value as DnsBlockRule['category'])}
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
              >
                <option value="c2">C2</option>
                <option value="phishing">Phishing</option>
                <option value="exfiltration">Exfiltration</option>
                <option value="anonymizer">Anonymizer</option>
              </select>
              <button
                type="submit"
                disabled={busy || !newDnsDomain.trim()}
                className="px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg"
              >
                Add Block
              </button>
            </form>
          )}
        </section>

        {/* Simulated Firewall Integration */}
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-700" aria-hidden="true" />
              <h2 className="font-display text-sm font-semibold text-slate-900">
                Perimeter Firewall Rules
              </h2>
              <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
                SIMULATED
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              Enforced ahead of the ZTNA application proxy to drop embargoed GeoIP or anonymizer exits
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Firewall test country"
              value={fwCountry}
              onChange={(e) => setFwCountry(e.target.value)}
              className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
            >
              <option value="US">US — San Francisco</option>
              <option value="DE">DE — Berlin</option>
              <option value="RU">RU — Embargoed GeoIP</option>
            </select>
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700">
              <input type="checkbox" checked={fwTor} onChange={(e) => setFwTor(e.target.checked)} />
              Tor Exit Node
            </label>
            <button
              type="button"
              disabled={busy}
              onClick={handleTestFirewall}
              className="ml-auto px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg"
            >
              Test Packet Rule
            </button>
          </div>

          {fwTestOutcome && (
            <p className={`text-xs p-2.5 rounded border ${fwTestOutcome.allowed ? 'bg-green-50 border-green-200 text-green-900' : 'bg-red-50 border-red-200 text-red-900'}`}>
              {fwTestOutcome.message}
            </p>
          )}

          <div className="divide-y divide-slate-100 text-xs">
            {(overview?.firewallRules || []).map((rule) => (
              <div key={rule.id} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="font-medium text-slate-900 truncate">{rule.name}</p>
                  <p className="font-mono text-[11px] text-slate-500 truncate">
                    {rule.action.toUpperCase()} · {rule.condition} · <span className="tabular-nums">{rule.hits}</span> hits
                  </p>
                </div>
                {isAdmin ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleToggleFirewallRule(rule.id)}
                    className={`px-2.5 py-1 text-[11px] font-semibold rounded border shrink-0 ${
                      rule.enabled
                        ? 'text-teal-800 border-teal-300 bg-teal-50'
                        : 'text-slate-600 border-slate-300 bg-slate-50'
                    }`}
                  >
                    {rule.enabled ? 'Enabled' : 'Disabled'}
                  </button>
                ) : (
                  <span className="font-mono text-[11px] text-slate-600">{rule.enabled ? 'Enabled' : 'Disabled'}</span>
                )}
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Admin SIEM JSON Export & Webhook Integration */}
      {isAdmin && (
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-3">
            <div>
              <h2 className="font-display text-sm font-semibold text-slate-900">
                SIEM Integration (JSON Log Export &amp; Webhook)
              </h2>
              <p className="text-xs text-slate-500">
                Export tamper-evident SHA-256 hash-chained audit logs, alerts, and firewall telemetry to external SIEM collectors
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => handleExportSiemJson(false)}
                className="px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg"
              >
                Preview JSON
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => handleExportSiemJson(true)}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                Export SIEM JSON
              </button>
            </div>
          </div>

          <form onSubmit={handleSendWebhook} className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-end">
            <div className="lg:col-span-6 space-y-1">
              <label htmlFor="siem-webhook-url" className="text-xs font-medium text-slate-700">
                SIEM Webhook Endpoint (HTTPS public collector)
              </label>
              <input
                id="siem-webhook-url"
                type="url"
                disabled={webhookSimulated}
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg disabled:bg-slate-100"
              />
            </div>

            <div className="lg:col-span-3 flex items-center gap-2 py-2">
              <input
                id="siem-sim-checkbox"
                type="checkbox"
                checked={webhookSimulated}
                onChange={(e) => setWebhookSimulated(e.target.checked)}
              />
              <label htmlFor="siem-sim-checkbox" className="text-xs text-slate-700">
                Use Local Receiver (SIMULATED)
              </label>
            </div>

            <div className="lg:col-span-3">
              <button
                type="submit"
                disabled={busy || (!webhookSimulated && !webhookUrl.trim())}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-teal-700 hover:bg-teal-800 rounded-lg disabled:opacity-50"
              >
                <Send className="w-3.5 h-3.5" aria-hidden="true" />
                Dispatch Webhook
              </button>
            </div>
          </form>

          {overview?.siemDeliveries && overview.siemDeliveries.length > 0 && (
            <div className="divide-y divide-slate-100 border-t border-slate-100 pt-2 text-xs">
              {overview.siemDeliveries.slice(0, 5).map((d) => (
                <div key={d.id} className="py-2 flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-slate-800 truncate">{d.message}</span>
                  <span
                    className={`font-mono text-[11px] font-semibold uppercase ${
                      d.status === 'failed' ? 'text-red-700' : 'text-green-700'
                    }`}
                  >
                    {d.status} {d.httpStatus ? `(${d.httpStatus})` : ''}
                  </span>
                </div>
              ))}
            </div>
          )}

          {siemPreviewJson && (
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs text-slate-600">
                <span className="font-mono font-semibold">zerogate.siem.v1 Preview</span>
                <button type="button" onClick={() => setSiemPreviewJson(null)} className="underline">
                  Close Preview
                </button>
              </div>
              <pre className="p-3 bg-slate-950 text-slate-100 rounded-lg text-[11px] font-mono overflow-x-auto max-h-64">
                {siemPreviewJson}
              </pre>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
