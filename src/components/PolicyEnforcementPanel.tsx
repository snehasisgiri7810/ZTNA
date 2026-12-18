import { useState } from 'react';
import { ShieldCheck, ShieldAlert, ShieldX, SlidersHorizontal, Play, Sparkles } from 'lucide-react';
import { api } from '../api/client';
import type {
  AccessContext,
  AiPolicyDraftResult,
  PolicyEvaluationResult,
  PolicyScope,
  PublicUser,
  RegisteredDevice,
  ZeroGateSession,
  ZeroTrustPolicy,
} from '../../shared/types';

interface PolicyEnforcementPanelProps {
  user: PublicUser;
  session: ZeroGateSession;
  devices: RegisteredDevice[];
  selectedDeviceId: string | null;
  policies: ZeroTrustPolicy[];
  lastEvaluation: PolicyEvaluationResult | null;
  onEvaluated: (res: { evaluation: PolicyEvaluationResult; currentSession: ZeroGateSession }) => Promise<void>;
  onPoliciesUpdated: () => Promise<void>;
  onError: (msg: string) => void;
  onStatus: (msg: string) => void;
}

export function PolicyEnforcementPanel({
  user,
  session,
  devices,
  selectedDeviceId,
  policies,
  lastEvaluation,
  onEvaluated,
  onPoliciesUpdated,
  onError,
  onStatus,
}: PolicyEnforcementPanelProps) {
  const [scope, setScope] = useState<PolicyScope>('global');
  const [context, setContext] = useState<AccessContext>({
    ipAddress: session.ipAddress || '203.0.113.10',
    country: 'US',
    city: 'San Francisco',
    hourUtc: 14,
    isNewLocation: false,
    isTorOrVpn: false,
  });
  const [autoRevokeOnDeny, setAutoRevokeOnDeny] = useState(true);
  const [busy, setBusy] = useState(false);

  // Step-up MFA inline form
  const [stepUpCode, setStepUpCode] = useState('');
  const [editingPolicyId, setEditingPolicyId] = useState<string | null>(null);
  const [policyDraft, setPolicyDraft] = useState<Partial<ZeroTrustPolicy>>({});

  // AI Policy Builder state (admin)
  const [aiPolicyPrompt, setAiPolicyPrompt] = useState(
    'Restrict Finance Treasury to admins and employees on managed encrypted devices from US or GB with posture at least 85 during business hours.',
  );
  const [aiPolicyDraft, setAiPolicyDraft] = useState<AiPolicyDraftResult | null>(null);
  const [aiPolicyBusy, setAiPolicyBusy] = useState(false);
  const [aiPolicyError, setAiPolicyError] = useState<string | null>(null);

  const activeDevice = devices.find((d) => d.id === selectedDeviceId) || devices[0] || null;

  async function handleRunPep() {
    setBusy(true);
    try {
      const res = await api.evaluatePep({
        deviceId: activeDevice?.id,
        scope,
        context,
        autoRevokeOnDeny,
      });
      await onEvaluated(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'PEP evaluation failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleStepUpMfa(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.fulfillStepUpMfa(stepUpCode);
      setStepUpCode('');
      onStatus(res.message);
      await onPoliciesUpdated();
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

  async function handleSavePolicy(policyId: string) {
    setBusy(true);
    try {
      await api.updatePolicy(policyId, policyDraft);
      setEditingPolicyId(null);
      setPolicyDraft({});
      onStatus('Zero Trust policy updated.');
      await onPoliciesUpdated();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to update policy.');
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateAiPolicy(e: React.FormEvent) {
    e.preventDefault();
    setAiPolicyBusy(true);
    setAiPolicyError(null);
    try {
      const res = await api.generateAiPolicyDraft({
        prompt: aiPolicyPrompt,
        targetScope: scope,
      });
      setAiPolicyDraft(res.draft);
      onStatus(`Generated AI policy draft targeting "${res.draft.targetScope}" scope.`);
    } catch (err) {
      setAiPolicyError(err instanceof Error ? err.message : 'Failed to generate AI policy draft.');
    } finally {
      setAiPolicyBusy(false);
    }
  }

  async function handleApplyAiPolicyDraft() {
    if (!aiPolicyDraft) return;
    const targetPol =
      policies.find((p) => p.targetScope === aiPolicyDraft.targetScope) || policies[0];
    if (!targetPol) {
      setAiPolicyError('No matching Zero Trust policy found for this scope.');
      return;
    }
    setBusy(true);
    try {
      await api.updatePolicy(targetPol.id, aiPolicyDraft.patch);
      onStatus(`Applied AI policy draft to "${targetPol.name}".`);
      setAiPolicyDraft(null);
      await onPoliciesUpdated();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to apply AI policy draft.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Top: Interactive Context + PEP Evaluation */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900">
              Policy Enforcement Point (PEP) &amp; Context Check
            </h2>
            <p className="text-xs text-slate-500">
              Every request passes through the server Policy Engine and Risk Engine (0–100)
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="pep-scope" className="text-xs font-medium text-slate-700">
                Target Policy Scope
              </label>
              <select
                id="pep-scope"
                value={scope}
                onChange={(e) => setScope(e.target.value as PolicyScope)}
                className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
              >
                <option value="global">Global Zero Trust Baseline</option>
                <option value="hr">HR Workforce Directory</option>
                <option value="finance">Finance Treasury &amp; Ledger</option>
                <option value="devops">DevOps Production Cluster</option>
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="pep-country" className="text-xs font-medium text-slate-700">
                Request Geo Country
              </label>
              <select
                id="pep-country"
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
                          : e.target.value === 'JP'
                            ? 'Tokyo'
                            : 'Moscow',
                  }))
                }
                className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
              >
                <option value="US">US — San Francisco</option>
                <option value="DE">DE — Berlin</option>
                <option value="JP">JP — Tokyo</option>
                <option value="RU">RU — Outside Allowlist</option>
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="pep-ip" className="text-xs font-medium text-slate-700">
                Source IP Address
              </label>
              <input
                id="pep-ip"
                type="text"
                value={context.ipAddress}
                onChange={(e) => setContext((c) => ({ ...c, ipAddress: e.target.value }))}
                className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="pep-hour" className="text-xs font-medium text-slate-700">
                Request Time (UTC Hour: {String(context.hourUtc).padStart(2, '0')}:00)
              </label>
              <input
                id="pep-hour"
                type="range"
                min={0}
                max={23}
                value={context.hourUtc}
                onChange={(e) => setContext((c) => ({ ...c, hourUtc: Number(e.target.value) }))}
                className="w-full accent-slate-900"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-4 pt-1 text-xs">
            <label className="inline-flex items-center gap-2 text-slate-700">
              <input
                type="checkbox"
                checked={context.isNewLocation}
                onChange={(e) => setContext((c) => ({ ...c, isNewLocation: e.target.checked }))}
                className="rounded border-slate-300"
              />
              New / Unfamiliar Location (+18 risk)
            </label>
            <label className="inline-flex items-center gap-2 text-slate-700">
              <input
                type="checkbox"
                checked={context.isTorOrVpn}
                onChange={(e) => setContext((c) => ({ ...c, isTorOrVpn: e.target.checked }))}
                className="rounded border-slate-300"
              />
              Tor / Untrusted VPN (+25 risk)
            </label>
            <label className="inline-flex items-center gap-2 text-slate-700">
              <input
                type="checkbox"
                checked={autoRevokeOnDeny}
                onChange={(e) => setAutoRevokeOnDeny(e.target.checked)}
                className="rounded border-slate-300"
              />
              Dynamic Session Revocation on Critical Risk
            </label>
          </div>

          <button
            type="button"
            disabled={busy}
            onClick={handleRunPep}
            className="w-full py-2.5 px-4 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 inline-flex items-center justify-center gap-2"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            Evaluate Policy &amp; Risk Score
          </button>
        </section>

        {/* Right: PEP Verdict & Risk Breakdown */}
        <section className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="border-b border-slate-100 pb-3 flex items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-sm font-semibold text-slate-900">
                Server Decision &amp; Risk Breakdown
              </h2>
              <p className="text-xs text-slate-500">
                Endpoint: {activeDevice ? activeDevice.name : 'No device bound'}
              </p>
            </div>
            {lastEvaluation && (
              <span
                className={`inline-flex items-center gap-1.5 text-xs font-bold uppercase ${
                  lastEvaluation.decision === 'allow'
                    ? 'text-green-700'
                    : lastEvaluation.decision === 'require_mfa'
                      ? 'text-amber-700'
                      : 'text-red-700'
                }`}
              >
                {lastEvaluation.decision === 'allow' && <ShieldCheck className="w-4 h-4" aria-hidden="true" />}
                {lastEvaluation.decision === 'require_mfa' && <ShieldAlert className="w-4 h-4" aria-hidden="true" />}
                {lastEvaluation.decision === 'deny' && <ShieldX className="w-4 h-4" aria-hidden="true" />}
                {lastEvaluation.decision.replace('_', ' ')}
              </span>
            )}
          </div>

          {!lastEvaluation ? (
            <p className="text-xs text-slate-500 py-8 text-center">
              Run a Policy Enforcement Point check on the left to compute Risk Score (0–100) and view policy enforcement results.
            </p>
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4 p-3.5 bg-slate-50 border border-slate-200 rounded-lg">
                <div>
                  <p className="text-xs text-slate-500">Risk Assessment Score</p>
                  <p className="text-xl font-mono font-bold text-slate-900">
                    {lastEvaluation.riskScore}/100
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500">Device Posture Score</p>
                  <p className="text-xl font-mono font-bold text-slate-900">
                    {lastEvaluation.postureScore}/100
                  </p>
                </div>
              </div>

              <div className="space-y-1.5">
                <p className="text-xs font-semibold text-slate-900">
                  Policy Reasons ({lastEvaluation.matchedPolicyName})
                </p>
                <ul className="space-y-1 text-xs text-slate-700">
                  {lastEvaluation.reasons.map((r) => (
                    <li key={r}>· {r}</li>
                  ))}
                </ul>
              </div>

              {lastEvaluation.riskFactors.length > 0 && (
                <div className="space-y-1.5 border-t border-slate-100 pt-3">
                  <p className="text-xs font-semibold text-slate-900">Contributing Risk Signals</p>
                  <ul className="divide-y divide-slate-100 text-xs">
                    {lastEvaluation.riskFactors.map((f) => (
                      <li key={f.signal} className="py-1.5 flex items-center justify-between gap-3">
                        <span className="text-slate-700">{f.detail}</span>
                        <span className="font-mono font-semibold text-slate-900 shrink-0">+{f.points}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {(lastEvaluation.decision === 'require_mfa' || session.stepUpRequired) && (
                <form onSubmit={handleStepUpMfa} className="p-3.5 bg-amber-50 border border-amber-200 rounded-lg space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-amber-900">
                      Step-Up MFA Verification Required
                    </p>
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
                      aria-label="Step-up TOTP code"
                      className="flex-1 px-3 py-1.5 text-xs font-mono border border-amber-300 rounded bg-white"
                    />
                    <button
                      type="submit"
                      disabled={busy || stepUpCode.length !== 6}
                      className="px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 rounded disabled:opacity-50"
                    >
                      Verify Step-Up
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Admin AI Natural-Language Policy Builder */}
      {user.role === 'admin' && (
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="border-b border-slate-100 pb-3">
            <h2 className="font-display text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-teal-700" aria-hidden="true" />
              AI Natural-Language Policy Builder
            </h2>
            <p className="text-xs text-slate-500">
              Describe access conditions in plain English to draft and apply a calibrated Zero Trust policy
            </p>
          </div>

          <form onSubmit={handleGenerateAiPolicy} className="flex flex-col sm:flex-row gap-2.5">
            <input
              type="text"
              value={aiPolicyPrompt}
              onChange={(e) => setAiPolicyPrompt(e.target.value)}
              aria-label="Natural-language policy requirement"
              placeholder="e.g. Require managed encrypted devices with posture >= 85 for Finance..."
              className="flex-1 px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
            />
            <button
              type="submit"
              disabled={aiPolicyBusy || aiPolicyPrompt.trim().length < 6}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
              {aiPolicyBusy ? 'Drafting...' : 'Draft Policy'}
            </button>
          </form>

          {aiPolicyError && (
            <div role="alert" className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-900">
              {aiPolicyError}
            </div>
          )}

          {aiPolicyDraft && (
            <div className="p-4 rounded-lg bg-slate-50 border border-slate-200 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <p className="text-xs font-semibold text-slate-900">
                    Draft for scope: <span className="font-mono uppercase">{aiPolicyDraft.targetScope}</span>
                  </p>
                  <p className="text-xs text-slate-600">{aiPolicyDraft.summary}</p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleApplyAiPolicyDraft}
                    className="px-3.5 py-1.5 text-xs font-semibold text-white bg-teal-800 hover:bg-teal-900 rounded-lg disabled:opacity-50"
                  >
                    Apply Policy to Scope
                  </button>
                  <button
                    type="button"
                    onClick={() => setAiPolicyDraft(null)}
                    className="px-2.5 py-1.5 text-xs font-medium text-slate-600 border border-slate-300 bg-white rounded-lg"
                  >
                    Discard
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono">
                <div className="bg-white border border-slate-200 rounded p-2">
                  <span className="text-slate-500 block">Roles</span>
                  <span className="text-slate-900">{aiPolicyDraft.patch.allowedRoles.join(', ')}</span>
                </div>
                <div className="bg-white border border-slate-200 rounded p-2">
                  <span className="text-slate-500 block">Min Posture</span>
                  <span className="text-slate-900">{aiPolicyDraft.patch.minPostureScore}/100</span>
                </div>
                <div className="bg-white border border-slate-200 rounded p-2">
                  <span className="text-slate-500 block">Step-Up / Deny</span>
                  <span className="text-slate-900">
                    {aiPolicyDraft.patch.stepUpRiskThreshold} / {aiPolicyDraft.patch.denyRiskThreshold}
                  </span>
                </div>
                <div className="bg-white border border-slate-200 rounded p-2">
                  <span className="text-slate-500 block">Countries</span>
                  <span className="text-slate-900">{aiPolicyDraft.patch.allowedCountries.join(', ')}</span>
                </div>
              </div>

              {aiPolicyDraft.warnings.length > 0 && (
                <ul className="text-[11px] text-amber-900 bg-amber-50 border border-amber-200 rounded p-2.5 space-y-0.5">
                  {aiPolicyDraft.warnings.map((w, idx) => (
                    <li key={idx}>• {w}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>
      )}

      {/* Bottom: Centralized Policy Management */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div>
            <h2 className="font-display text-sm font-semibold text-slate-900 flex items-center gap-2">
              <SlidersHorizontal className="w-4 h-4 text-slate-700" aria-hidden="true" />
              Centralized Zero Trust Policies
            </h2>
            <p className="text-xs text-slate-500">
              {user.role === 'admin'
                ? 'Configure RBAC, device posture minimums, and risk score thresholds'
                : 'Read-only view of centralized policies enforced by the server PEP'}
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="py-2.5 pr-4 font-medium">Policy</th>
                <th className="py-2.5 pr-4 font-medium">Allowed Roles</th>
                <th className="py-2.5 pr-4 font-medium">Min Posture</th>
                <th className="py-2.5 pr-4 font-medium">Requirements</th>
                <th className="py-2.5 pr-4 font-medium">Step-Up / Deny Risk</th>
                {user.role === 'admin' && <th className="py-2.5 text-right font-medium">Edit</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {policies.map((pol) => {
                const isEditing = editingPolicyId === pol.id;
                return (
                  <tr key={pol.id} className="hover:bg-slate-50">
                    <td className="py-3 pr-4">
                      <p className="font-semibold text-slate-900">{pol.name}</p>
                      <p className="text-slate-500">{pol.description}</p>
                    </td>
                    <td className="py-3 pr-4 font-mono text-slate-700">
                      {pol.allowedRoles.join(', ')}
                    </td>
                    <td className="py-3 pr-4 font-mono text-slate-900">
                      {isEditing ? (
                        <input
                          type="number"
                          min={0}
                          max={100}
                          aria-label={`Minimum posture for ${pol.name}`}
                          value={policyDraft.minPostureScore ?? pol.minPostureScore}
                          onChange={(e) =>
                            setPolicyDraft((d) => ({ ...d, minPostureScore: Number(e.target.value) }))
                          }
                          className="w-16 px-2 py-1 border border-slate-300 rounded bg-white"
                        />
                      ) : (
                        `${pol.minPostureScore}/100`
                      )}
                    </td>
                    <td className="py-3 pr-4 text-slate-600">
                      {[
                        pol.requireDiskEncryption ? 'Encryption' : null,
                        pol.requireAntivirus ? 'Antivirus' : null,
                        pol.requireManagedDevice ? 'Managed' : null,
                        pol.businessHoursOnly ? 'Business Hours' : null,
                      ]
                        .filter(Boolean)
                        .join(' · ') || 'Baseline'}
                    </td>
                    <td className="py-3 pr-4 font-mono text-slate-800">
                      {isEditing ? (
                        <div className="flex items-center gap-1">
                          <input
                            type="number"
                            min={5}
                            max={95}
                            aria-label={`Step-up threshold for ${pol.name}`}
                            value={policyDraft.stepUpRiskThreshold ?? pol.stepUpRiskThreshold}
                            onChange={(e) =>
                              setPolicyDraft((d) => ({ ...d, stepUpRiskThreshold: Number(e.target.value) }))
                            }
                            className="w-14 px-1.5 py-1 border border-slate-300 rounded bg-white"
                          />
                          <span>/</span>
                          <input
                            type="number"
                            min={10}
                            max={100}
                            aria-label={`Deny threshold for ${pol.name}`}
                            value={policyDraft.denyRiskThreshold ?? pol.denyRiskThreshold}
                            onChange={(e) =>
                              setPolicyDraft((d) => ({ ...d, denyRiskThreshold: Number(e.target.value) }))
                            }
                            className="w-14 px-1.5 py-1 border border-slate-300 rounded bg-white"
                          />
                        </div>
                      ) : (
                        `${pol.stepUpRiskThreshold} / ${pol.denyRiskThreshold}`
                      )}
                    </td>
                    {user.role === 'admin' && (
                      <td className="py-3 text-right whitespace-nowrap space-x-2">
                        {isEditing ? (
                          <>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleSavePolicy(pol.id)}
                              className="px-2.5 py-1 text-xs font-semibold text-white bg-slate-900 rounded"
                            >
                              Save
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setEditingPolicyId(null);
                                setPolicyDraft({});
                              }}
                              className="px-2.5 py-1 text-xs font-medium text-slate-600 border border-slate-300 rounded"
                            >
                              Cancel
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            onClick={() => {
                              setEditingPolicyId(pol.id);
                              setPolicyDraft({
                                minPostureScore: pol.minPostureScore,
                                stepUpRiskThreshold: pol.stepUpRiskThreshold,
                                denyRiskThreshold: pol.denyRiskThreshold,
                              });
                            }}
                            className="px-2.5 py-1 text-xs font-medium text-slate-700 border border-slate-300 rounded hover:bg-slate-50"
                          >
                            Edit
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
