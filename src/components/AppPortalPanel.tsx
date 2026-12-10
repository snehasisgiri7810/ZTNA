import { useCallback, useEffect, useState } from 'react';
import {
  AppWindow,
  ArrowRight,
  CheckCircle2,
  EyeOff,
  Lock,
  Network,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Wifi,
  WifiOff,
  XCircle,
} from 'lucide-react';
import { ApiError, api } from '../api/client';
import type {
  AccessContext,
  AppAccessRequest,
  InternalAppDescriptor,
  InternalAppId,
  PolicyEvaluationResult,
  ProxiedAppResponse,
  PublicUser,
  RegisteredDevice,
  SecureTunnelState,
  ZeroGateSession,
} from '../../shared/types';

interface AppPortalPanelProps {
  user: PublicUser;
  session: ZeroGateSession;
  devices: RegisteredDevice[];
  selectedDeviceId: string | null;
  onSessionSignOut: (reason: string) => void;
  onSessionRefresh: () => Promise<void>;
  onError: (msg: string) => void;
  onStatus: (msg: string) => void;
}

const DEFAULT_CONTEXT: AccessContext = {
  ipAddress: '203.0.113.10',
  country: 'US',
  city: 'San Francisco',
  hourUtc: 14,
  isNewLocation: false,
  isTorOrVpn: false,
};

export function AppPortalPanel({
  user,
  session,
  devices,
  selectedDeviceId,
  onSessionSignOut,
  onSessionRefresh,
  onError,
  onStatus,
}: AppPortalPanelProps) {
  const [visibleApps, setVisibleApps] = useState<InternalAppDescriptor[]>([]);
  const [hiddenAppCount, setHiddenAppCount] = useState(0);
  const [requestableApps, setRequestableApps] = useState<
    Array<{ id: InternalAppId; name: string; category: string }>
  >([]);
  const [myRequests, setMyRequests] = useState<AppAccessRequest[]>([]);
  const [allRequests, setAllRequests] = useState<AppAccessRequest[]>([]);
  const [tunnel, setTunnel] = useState<SecureTunnelState | null>(null);

  const [context, setContext] = useState<AccessContext>({
    ...DEFAULT_CONTEXT,
    ipAddress: session.ipAddress || DEFAULT_CONTEXT.ipAddress,
  });
  const [activeAppId, setActiveAppId] = useState<InternalAppId | null>(null);
  const [proxiedApp, setProxiedApp] = useState<ProxiedAppResponse | null>(null);
  const [proxyBlock, setProxyBlock] = useState<{
    code: string;
    message: string;
    evaluation?: PolicyEvaluationResult;
  } | null>(null);
  const [stepUpCode, setStepUpCode] = useState('');

  // Access request form
  const [reqAppId, setReqAppId] = useState<InternalAppId>('finance');
  const [reqDuration, setReqDuration] = useState<number>(24);
  const [reqJustification, setReqJustification] = useState('');
  const [busy, setBusy] = useState(false);

  const activeDevice = devices.find((d) => d.id === selectedDeviceId) || devices[0] || null;

  const loadPortal = useCallback(async () => {
    try {
      const state = await api.getPortalState();
      setVisibleApps(state.visibleApps);
      setHiddenAppCount(state.hiddenAppCount);
      setRequestableApps(state.requestableApps);
      setMyRequests(state.myRequests);
      setAllRequests(state.allRequests);
      setTunnel(state.tunnel);
      if (state.requestableApps.length > 0) {
        setReqAppId((prev) =>
          state.requestableApps.some((a) => a.id === prev) ? prev : state.requestableApps[0].id,
        );
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to load application portal.');
    }
  }, [onError]);

  useEffect(() => {
    loadPortal();
  }, [loadPortal]);

  async function handleToggleTunnel() {
    if (!tunnel) return;
    setBusy(true);
    setProxyBlock(null);
    try {
      const res = await api.setTunnelConnected(!tunnel.connected);
      setTunnel(res.tunnel);
      onStatus(
        res.tunnel.connected
          ? `Simulated encrypted ZTNA tunnel established (${res.tunnel.tunnelId}).`
          : 'Simulated encrypted ZTNA tunnel disconnected. Proxy access will now fail closed.',
      );
      await onSessionRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to update client tunnel.');
    } finally {
      setBusy(false);
    }
  }

  async function handleOpenApp(appId: InternalAppId) {
    setBusy(true);
    setActiveAppId(appId);
    setProxyBlock(null);
    try {
      const data = await api.accessProxiedApp(appId, {
        deviceId: activeDevice?.id,
        context,
      });
      setProxiedApp(data);
      setTunnel(data.tunnel);
      onStatus(
        `Proxied into ${data.app.name} via ${data.proxyMeta.connectorId} (Posture ${data.proxyMeta.pepDecision.postureScore}/100, Risk ${data.proxyMeta.pepDecision.riskScore}/100).`,
      );
      await onSessionRefresh();
    } catch (err) {
      setProxiedApp(null);
      if (err instanceof ApiError) {
        if (err.currentSession?.status === 'revoked') {
          onSessionSignOut(err.currentSession.revokeReason || 'Session revoked by Zero Trust Policy.');
          return;
        }
        setProxyBlock({
          code: err.code || 'PEP_DENIED',
          message: err.message,
          evaluation: err.evaluation,
        });
      } else {
        setProxyBlock({
          code: 'PROXY_ERROR',
          message: err instanceof Error ? err.message : 'Proxy access denied.',
        });
      }
      await loadPortal();
      await onSessionRefresh();
    } finally {
      setBusy(false);
    }
  }

  async function handleProxiedAction(actionType: string, targetId?: string) {
    if (!activeAppId) return;
    setBusy(true);
    try {
      const data = await api.executeProxiedAppAction(activeAppId, {
        deviceId: activeDevice?.id,
        context,
        actionType,
        targetId,
      });
      setProxiedApp(data);
      setTunnel(data.tunnel);
      onStatus(`Proxied action "${actionType}" verified by PEP and applied on ${data.app.name}.`);
      await onSessionRefresh();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.currentSession?.status === 'revoked') {
          onSessionSignOut(err.currentSession.revokeReason || 'Session revoked by Zero Trust Policy.');
          return;
        }
        setProxyBlock({
          code: err.code || 'PEP_DENIED',
          message: err.message,
          evaluation: err.evaluation,
        });
        setProxiedApp(null);
      } else {
        onError(err instanceof Error ? err.message : 'Proxied action failed.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleStepUpFromProxy(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.fulfillStepUpMfa(stepUpCode);
      setStepUpCode('');
      onStatus(res.message);
      await onSessionRefresh();
      if (activeAppId) {
        await handleOpenApp(activeAppId);
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Invalid step-up OTP code.');
    } finally {
      setBusy(false);
    }
  }

  async function handleFillDemoOtp() {
    try {
      const res = await api.getDemoTotpPreview();
      setStepUpCode(res.code);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Demo OTP unavailable.');
    }
  }

  async function handleSubmitAccessRequest(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.submitAppAccessRequest({
        appId: reqAppId,
        justification: reqJustification,
        durationHours: reqDuration,
      });
      setReqJustification('');
      onStatus(res.message);
      await loadPortal();
      await onSessionRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to submit access request.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDecideAccessRequest(requestId: string, decision: 'approved' | 'rejected') {
    setBusy(true);
    try {
      const res = await api.decideAppAccessRequest(requestId, { decision });
      onStatus(res.message);
      await loadPortal();
      await onSessionRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to update access request.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Secure Client Connection Status (SIMULATED) */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1.5 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            {tunnel?.connected ? (
              <Wifi className="w-4 h-4 text-green-700 shrink-0" aria-hidden="true" />
            ) : (
              <WifiOff className="w-4 h-4 text-red-700 shrink-0" aria-hidden="true" />
            )}
            <h2 className="font-display text-sm font-semibold text-slate-900">
              Secure Client Connection &amp; Encrypted Tunnel
            </h2>
            <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
              SIMULATED
            </span>
            <span
              className={`text-xs font-semibold ${
                tunnel?.connected ? 'text-green-700' : 'text-red-700'
              }`}
            >
              {tunnel?.connected ? 'Tunnel Active' : 'Disconnected'}
            </span>
          </div>
          {tunnel && (
            <p className="text-xs text-slate-600 flex flex-wrap gap-x-3 gap-y-1">
              <span>
                Protocol: <span className="font-mono text-slate-900">{tunnel.cipherSuite}</span>
              </span>
              <span>
                Virtual IP: <span className="font-mono text-slate-900">{tunnel.clientVirtualIp}</span>
              </span>
              <span>
                Gateway: <span className="font-mono text-slate-900">{tunnel.gatewayRegion}</span>
              </span>
              <span>
                Traffic:{' '}
                <span className="font-mono text-slate-900">
                  {tunnel.bytesTx.toLocaleString()} B TX / {tunnel.bytesRx.toLocaleString()} B RX
                </span>
              </span>
            </p>
          )}
        </div>
        <button
          type="button"
          disabled={busy || !tunnel}
          onClick={handleToggleTunnel}
          className={`px-3.5 py-2 text-xs font-semibold rounded-lg border whitespace-nowrap shrink-0 transition-colors ${
            tunnel?.connected
              ? 'text-red-700 border-red-200 bg-red-50 hover:bg-red-100'
              : 'text-white bg-slate-900 border-slate-900 hover:bg-slate-800'
          }`}
        >
          {tunnel?.connected ? 'Disconnect Tunnel' : 'Connect Encrypted Tunnel'}
        </button>
      </section>

      {/* Software-Defined Perimeter (SDP) App Portal */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-3">
          <div>
            <h2 className="font-display text-sm font-semibold text-slate-900">
              Authorized Application Portal (Software-Defined Perimeter)
            </h2>
            <p className="text-xs text-slate-500">
              Micro-segmented internal apps are only revealed after identity, entitlement, and server authorization
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs font-mono text-slate-600 shrink-0">
            <EyeOff className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            <span>
              {hiddenAppCount > 0
                ? `${hiddenAppCount} app${hiddenAppCount > 1 ? 's' : ''} hidden by SDP`
                : 'Full perimeter unlocked'}
            </span>
          </div>
        </div>

        {/* Context strip applied when proxying */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 p-3.5 bg-slate-50 border border-slate-200 rounded-lg text-xs">
          <div className="space-y-1">
            <label htmlFor="proxy-country" className="font-medium text-slate-700">
              Proxy Context Country
            </label>
            <select
              id="proxy-country"
              value={context.country}
              onChange={(e) =>
                setContext((c) => ({
                  ...c,
                  country: e.target.value,
                  city:
                    e.target.value === 'US'
                      ? 'San Francisco'
                      : e.target.value === 'DE'
                        ? 'Berlin'
                        : 'Moscow',
                }))
              }
              className="w-full px-2.5 py-1.5 border border-slate-300 rounded bg-white"
            >
              <option value="US">US — San Francisco</option>
              <option value="DE">DE — Berlin</option>
              <option value="RU">RU — Blocked Region</option>
            </select>
          </div>

          <div className="space-y-1">
            <label htmlFor="proxy-hour" className="font-medium text-slate-700">
              Access Time (UTC: {String(context.hourUtc).padStart(2, '0')}:00)
            </label>
            <input
              id="proxy-hour"
              type="range"
              min={0}
              max={23}
              value={context.hourUtc}
              onChange={(e) => setContext((c) => ({ ...c, hourUtc: Number(e.target.value) }))}
              className="w-full accent-slate-900 mt-1.5"
            />
          </div>

          <label className="inline-flex items-center gap-2 text-slate-700 self-end pb-1.5">
            <input
              type="checkbox"
              checked={context.isNewLocation}
              onChange={(e) => setContext((c) => ({ ...c, isNewLocation: e.target.checked }))}
              className="rounded border-slate-300"
            />
            Unfamiliar Location (+18)
          </label>

          <label className="inline-flex items-center gap-2 text-slate-700 self-end pb-1.5">
            <input
              type="checkbox"
              checked={context.isTorOrVpn}
              onChange={(e) => setContext((c) => ({ ...c, isTorOrVpn: e.target.checked }))}
              className="rounded border-slate-300"
            />
            Untrusted VPN / Tor (+25)
          </label>
        </div>

        {visibleApps.length === 0 ? (
          <div className="p-6 border border-dashed border-slate-300 rounded-lg text-center space-y-2">
            <Lock className="w-5 h-5 text-slate-500 mx-auto" aria-hidden="true" />
            <p className="text-sm font-medium text-slate-900">
              No internal applications are exposed to your perimeter.
            </p>
            <p className="text-xs text-slate-500 max-w-md mx-auto">
              ZeroGate&apos;s Software-Defined Perimeter conceals unauthorized services. Submit an Access Request below to obtain time-bound approval.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {visibleApps.map((app) => {
              const isOpen = proxiedApp?.app.id === app.id;
              return (
                <div
                  key={app.id}
                  className={`p-4 rounded-xl border flex flex-col justify-between gap-4 ${
                    isOpen ? 'border-slate-900 bg-slate-50' : 'border-slate-200 bg-white'
                  }`}
                >
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <p className="text-xs font-medium text-teal-800">{app.category}</p>
                        <h3 className="font-display text-sm font-semibold text-slate-900 mt-0.5">
                          {app.name}
                        </h3>
                      </div>
                      <AppWindow className="w-4 h-4 text-slate-500 shrink-0" aria-hidden="true" />
                    </div>
                    <p className="text-xs text-slate-600 leading-relaxed">{app.subtitle}</p>
                    <div className="text-xs font-mono text-slate-500 space-y-0.5 pt-1 border-t border-slate-100">
                      <p>Connector: {app.connectorId}</p>
                      <p>Origin: {app.connectorHost}</p>
                      <p>Min Posture: {app.minPostureScore}/100 · {app.dataClassification}</p>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleOpenApp(app.id)}
                    className="w-full py-2 px-3 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 inline-flex items-center justify-center gap-1.5"
                  >
                    <Play className="w-3.5 h-3.5" aria-hidden="true" />
                    {isOpen ? 'Refresh Proxy Session' : 'Open via ZTNA Proxy'}
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Proxy PEP Enforcement Block Feedback */}
      {proxyBlock && (
        <section className="bg-white border border-red-300 rounded-xl p-5 space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-start gap-2.5">
              {proxyBlock.code === 'PEP_STEP_UP_REQUIRED' ? (
                <ShieldAlert className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" aria-hidden="true" />
              ) : (
                <ShieldX className="w-5 h-5 text-red-700 shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <div className="space-y-1">
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  {proxyBlock.code === 'PEP_STEP_UP_REQUIRED'
                    ? 'Proxy Paused — Step-Up MFA Required'
                    : 'ZTNA Application Proxy Blocked Request'}
                </h3>
                <p className="text-xs text-slate-700">{proxyBlock.message}</p>
                {proxyBlock.evaluation && (
                  <p className="text-xs font-mono text-slate-600">
                    Policy: {proxyBlock.evaluation.matchedPolicyName} · Posture{' '}
                    {proxyBlock.evaluation.postureScore}/100 · Risk {proxyBlock.evaluation.riskScore}/100
                  </p>
                )}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setProxyBlock(null)}
              className="text-xs font-medium text-slate-500 underline shrink-0"
            >
              Close
            </button>
          </div>

          {(proxyBlock.code === 'PEP_STEP_UP_REQUIRED' || session.stepUpRequired) && (
            <form
              onSubmit={handleStepUpFromProxy}
              className="p-3.5 bg-amber-50 border border-amber-200 rounded-lg space-y-2.5 max-w-md"
            >
              <div className="flex items-center justify-between gap-2">
                <p className="text-xs font-semibold text-amber-900">Verify TOTP to Unlock Proxy</p>
                {user.isDemoAccount && (
                  <button
                    type="button"
                    onClick={handleFillDemoOtp}
                    className="text-xs font-medium text-teal-800 underline"
                  >
                    Fill Demo OTP
                  </button>
                )}
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  maxLength={6}
                  value={stepUpCode}
                  onChange={(e) => setStepUpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="6-digit TOTP"
                  aria-label="Proxy step-up TOTP"
                  className="flex-1 px-3 py-1.5 text-xs font-mono border border-amber-300 rounded bg-white"
                />
                <button
                  type="submit"
                  disabled={busy || stepUpCode.length !== 6}
                  className="px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 rounded disabled:opacity-50"
                >
                  Verify &amp; Open
                </button>
              </div>
            </form>
          )}
        </section>
      )}

      {/* Live Proxied Internal Demo Application Viewport */}
      {proxiedApp && (
        <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          {/* ZTNA Proxy Hop Bar */}
          <div className="bg-slate-900 text-white px-5 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-2 font-mono">
              <ShieldCheck className="w-4 h-4 text-teal-400 shrink-0" aria-hidden="true" />
              <span>Browser ({proxiedApp.proxyMeta.tlsMode})</span>
              <ArrowRight className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
              <span>{proxiedApp.proxyMeta.gatewayNode}</span>
              <ArrowRight className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
              <span>Tunnel SIMULATED</span>
              <ArrowRight className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
              <span>
                {proxiedApp.proxyMeta.connectorId} ({proxiedApp.proxyMeta.upstreamTarget})
              </span>
            </div>
            <div className="font-mono text-slate-300">
              PEP: ALLOW · Risk {proxiedApp.proxyMeta.pepDecision.riskScore}/100 · Req{' '}
              {proxiedApp.proxyMeta.requestId}
            </div>
          </div>

          <div className="p-5 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-3">
              <div>
                <p className="text-xs font-mono text-teal-800 uppercase">
                  Proxied Internal Application · {proxiedApp.app.dataClassification}
                </p>
                <h3 className="font-display text-base font-bold text-slate-900">
                  {proxiedApp.app.name}
                </h3>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => handleOpenApp(proxiedApp.app.id)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-lg hover:bg-slate-50"
              >
                <RefreshCw className="w-3 h-3" aria-hidden="true" />
                Re-Verify PEP &amp; Reload
              </button>
            </div>

            {/* 1. HR Demo App */}
            {proxiedApp.hrData && (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-7 space-y-3">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-semibold text-slate-900">Workforce Directory</h4>
                    <span className="text-xs font-mono text-slate-500">
                      Next Payroll: {proxiedApp.hrData.nextPayrollDate}
                    </span>
                  </div>
                  <div className="overflow-x-auto border border-slate-200 rounded-lg">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="bg-slate-50 border-b border-slate-200 text-slate-500">
                          <th className="py-2 px-3 font-medium">Employee</th>
                          <th className="py-2 px-3 font-medium">Role &amp; Dept</th>
                          <th className="py-2 px-3 font-medium">Location</th>
                          <th className="py-2 px-3 font-medium">Clearance</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {proxiedApp.hrData.employees.map((emp) => (
                          <tr key={emp.id}>
                            <td className="py-2.5 px-3 font-medium text-slate-900">{emp.name}</td>
                            <td className="py-2.5 px-3 text-slate-600">
                              {emp.title} · {emp.department}
                            </td>
                            <td className="py-2.5 px-3 text-slate-600">{emp.location}</td>
                            <td className="py-2.5 px-3 font-mono text-slate-800">{emp.clearance}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="lg:col-span-5 space-y-3">
                  <h4 className="text-xs font-semibold text-slate-900">Pending PTO Requests</h4>
                  <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg px-3.5">
                    {proxiedApp.hrData.ptoRequests.map((pto) => (
                      <div key={pto.id} className="py-3 flex items-center justify-between gap-3 text-xs">
                        <div>
                          <p className="font-medium text-slate-900">{pto.employeeName}</p>
                          <p className="text-slate-500">
                            {pto.dates} ({pto.days}d)
                          </p>
                        </div>
                        {pto.status === 'pending' ? (
                          <div className="flex gap-1.5 shrink-0">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleProxiedAction('approve_pto', pto.id)}
                              className="px-2.5 py-1 font-semibold text-white bg-teal-700 rounded hover:bg-teal-800"
                            >
                              Approve
                            </button>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleProxiedAction('decline_pto', pto.id)}
                              className="px-2.5 py-1 font-medium text-red-700 border border-red-200 rounded hover:bg-red-50"
                            >
                              Decline
                            </button>
                          </div>
                        ) : (
                          <span
                            className={`font-semibold capitalize ${
                              pto.status === 'approved' ? 'text-green-700' : 'text-red-700'
                            }`}
                          >
                            {pto.status}
                          </span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* 2. Finance Demo App */}
            {proxiedApp.financeData && (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-7 space-y-3">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-semibold text-slate-900">Treasury Accounts</h4>
                    <span className="text-xs font-mono text-slate-500">
                      {proxiedApp.financeData.quarterStatus}
                    </span>
                  </div>
                  <div className="overflow-x-auto border border-slate-200 rounded-lg">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="bg-slate-50 border-b border-slate-200 text-slate-500">
                          <th className="py-2 px-3 font-medium">Account</th>
                          <th className="py-2 px-3 font-medium">IBAN</th>
                          <th className="py-2 px-3 font-medium text-right">Balance</th>
                          <th className="py-2 px-3 font-medium">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {proxiedApp.financeData.accounts.map((acct) => (
                          <tr key={acct.id}>
                            <td className="py-2.5 px-3 font-medium text-slate-900">{acct.name}</td>
                            <td className="py-2.5 px-3 font-mono text-slate-600">{acct.maskedIban}</td>
                            <td className="py-2.5 px-3 font-mono text-right text-slate-900">
                              ${acct.balanceUsd.toLocaleString()}
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`font-semibold ${
                                  acct.status === 'active' ? 'text-green-700' : 'text-amber-700'
                                }`}
                              >
                                {acct.status === 'active' ? 'Active' : 'Audit Hold'}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="lg:col-span-5 space-y-3">
                  <h4 className="text-xs font-semibold text-slate-900">Dual-Control Wire Queue</h4>
                  <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg px-3.5">
                    {proxiedApp.financeData.wires.map((wire) => (
                      <div key={wire.id} className="py-3 flex items-center justify-between gap-3 text-xs">
                        <div className="min-w-0">
                          <p className="font-medium text-slate-900 truncate">{wire.beneficiary}</p>
                          <p className="font-mono text-slate-500">
                            ${wire.amountUsd.toLocaleString()} · {wire.reference}
                          </p>
                        </div>
                        {wire.status === 'pending_release' ? (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleProxiedAction('release_wire', wire.id)}
                            className="px-2.5 py-1 font-semibold text-white bg-slate-900 rounded hover:bg-slate-800 shrink-0"
                          >
                            Release Wire
                          </button>
                        ) : (
                          <span className="font-semibold text-green-700 shrink-0">Released</span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* 3. DevOps Demo App */}
            {proxiedApp.devopsData && (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-6 space-y-3">
                  <h4 className="text-xs font-semibold text-slate-900">Production Kubernetes Clusters</h4>
                  <div className="overflow-x-auto border border-slate-200 rounded-lg">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="bg-slate-50 border-b border-slate-200 text-slate-500">
                          <th className="py-2 px-3 font-medium">Cluster</th>
                          <th className="py-2 px-3 font-medium">Region</th>
                          <th className="py-2 px-3 font-medium text-right">Nodes</th>
                          <th className="py-2 px-3 font-medium text-right">CPU</th>
                          <th className="py-2 px-3 font-medium">Health</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {proxiedApp.devopsData.clusters.map((cls) => (
                          <tr key={cls.id}>
                            <td className="py-2.5 px-3 font-mono font-medium text-slate-900">{cls.name}</td>
                            <td className="py-2.5 px-3 font-mono text-slate-600">{cls.region}</td>
                            <td className="py-2.5 px-3 font-mono text-right text-slate-800">{cls.nodes}</td>
                            <td className="py-2.5 px-3 font-mono text-right text-slate-800">{cls.cpuPercent}%</td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`font-semibold capitalize ${
                                  cls.status === 'healthy' ? 'text-green-700' : 'text-amber-700'
                                }`}
                              >
                                {cls.status}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="lg:col-span-6 space-y-3">
                  <h4 className="text-xs font-semibold text-slate-900">Service Secrets &amp; Canary Controls</h4>
                  <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg px-3.5">
                    {proxiedApp.devopsData.deployments.map((dep) => (
                      <div key={dep.id} className="py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                        <div>
                          <p className="font-mono font-semibold text-slate-900">
                            {dep.service} ({dep.version})
                          </p>
                          <p className="text-slate-500">
                            Key Age: <span className="font-mono">{dep.keyRotationAgeDays}d</span> · Canary:{' '}
                            <span className="font-semibold">{dep.canaryEnabled ? 'Active' : 'Off'}</span>
                          </p>
                        </div>
                        <div className="flex gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleProxiedAction('rotate_key', dep.id)}
                            className="px-2.5 py-1 font-medium text-slate-800 border border-slate-300 rounded hover:bg-slate-50"
                          >
                            Rotate Key
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleProxiedAction('toggle_canary', dep.id)}
                            className="px-2.5 py-1 font-semibold text-white bg-slate-900 rounded hover:bg-slate-800"
                          >
                            {dep.canaryEnabled ? 'Disable Canary' : 'Enable Canary'}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Application Access Request Form + Workflow */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Network className="w-4 h-4 text-slate-700" aria-hidden="true" />
              Request Application Access
            </h2>
            <p className="text-xs text-slate-500">
              Submit a time-bound entitlement request for admin approval
            </p>
          </div>

          {requestableApps.length === 0 ? (
            <p className="text-xs text-slate-600 py-4">
              Your identity already holds active authorization for all segmented applications.
            </p>
          ) : (
            <form onSubmit={handleSubmitAccessRequest} className="space-y-3">
              <div className="space-y-1">
                <label htmlFor="req-app" className="text-xs font-medium text-slate-700">
                  Target Application
                </label>
                <select
                  id="req-app"
                  value={reqAppId}
                  onChange={(e) => setReqAppId(e.target.value as InternalAppId)}
                  className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
                >
                  {requestableApps.map((app) => (
                    <option key={app.id} value={app.id}>
                      {app.name} ({app.category})
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1">
                <label htmlFor="req-duration" className="text-xs font-medium text-slate-700">
                  Access Window
                </label>
                <select
                  id="req-duration"
                  value={reqDuration}
                  onChange={(e) => setReqDuration(Number(e.target.value))}
                  className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
                >
                  <option value={4}>4 Hours (Emergency / Break-glass)</option>
                  <option value={24}>24 Hours (Standard Audit Window)</option>
                  <option value={168}>7 Days (Project Sprint)</option>
                </select>
              </div>

              <div className="space-y-1">
                <label htmlFor="req-justification" className="text-xs font-medium text-slate-700">
                  Business Justification
                </label>
                <textarea
                  id="req-justification"
                  rows={2}
                  required
                  value={reqJustification}
                  onChange={(e) => setReqJustification(e.target.value)}
                  placeholder="Describe why scoped proxy access is required..."
                  className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                />
              </div>

              <button
                type="submit"
                disabled={busy || reqJustification.trim().length < 8}
                className="w-full py-2 px-4 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50"
              >
                Submit Access Request
              </button>
            </form>
          )}
        </section>

        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900">
              {user.role === 'admin' ? 'Application Access Approval Queue' : 'My Access Requests'}
            </h2>
            <p className="text-xs text-slate-500">
              {user.role === 'admin'
                ? 'Approve or reject time-bound SDP entitlements for internal applications'
                : 'Track approval status for requested internal applications'}
            </p>
          </div>

          {(user.role === 'admin' ? allRequests : myRequests).length === 0 ? (
            <p className="text-xs text-slate-500 py-4">No application access requests recorded yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2 pr-3 font-medium">Requester</th>
                    <th className="py-2 pr-3 font-medium">App &amp; Window</th>
                    <th className="py-2 pr-3 font-medium">Justification</th>
                    <th className="py-2 pr-3 font-medium">Status</th>
                    {user.role === 'admin' && <th className="py-2 text-right font-medium">Action</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {(user.role === 'admin' ? allRequests : myRequests).map((req) => (
                    <tr key={req.id} className="hover:bg-slate-50">
                      <td className="py-2.5 pr-3">
                        <p className="font-medium text-slate-900">{req.userDisplayName}</p>
                        <p className="font-mono text-slate-500">{req.userRole}</p>
                      </td>
                      <td className="py-2.5 pr-3">
                        <p className="font-medium text-slate-900">{req.appName}</p>
                        <p className="font-mono text-slate-500">{req.durationHours}h grant</p>
                      </td>
                      <td className="py-2.5 pr-3 text-slate-600 max-w-xs">{req.justification}</td>
                      <td className="py-2.5 pr-3">
                        <span
                          className={`font-semibold capitalize ${
                            req.status === 'approved'
                              ? 'text-green-700'
                              : req.status === 'rejected'
                                ? 'text-red-700'
                                : 'text-amber-700'
                          }`}
                        >
                          {req.status}
                        </span>
                      </td>
                      {user.role === 'admin' && (
                        <td className="py-2.5 text-right whitespace-nowrap space-x-1.5">
                          {req.status === 'pending' && (
                            <>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => handleDecideAccessRequest(req.id, 'approved')}
                                className="inline-flex items-center gap-1 px-2 py-1 text-xs font-semibold text-white bg-teal-700 rounded hover:bg-teal-800"
                              >
                                <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
                                Approve
                              </button>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => handleDecideAccessRequest(req.id, 'rejected')}
                                className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-red-700 border border-red-200 rounded hover:bg-red-50"
                              >
                                <XCircle className="w-3 h-3" aria-hidden="true" />
                                Reject
                              </button>
                            </>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
