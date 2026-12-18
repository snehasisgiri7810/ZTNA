import { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  HardDrive,
  Laptop,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  X,
  XCircle,
} from 'lucide-react';
import type { DevicePosture, PatchLevel, RegisteredDevice } from '../../shared/types';

interface DevicePostureCheckModalProps {
  open: boolean;
  device: RegisteredDevice | null;
  busy: boolean;
  onClose: () => void;
  onApplyPosture: (patch: Partial<DevicePosture>) => Promise<void>;
}

type CheckPhase = 'encryption' | 'os_patch' | 'mdm';
type ProbeStatus = 'idle' | 'running' | 'passed' | 'flagged';

interface SimulatedTelemetryDetails {
  cipherSuite: string;
  keyEscrow: string;
  buildChannel: string;
  cveAdvisory: string;
  mdmAuthority: string;
  certStatus: string;
}

const SUPPORTED_OS_OPTIONS = [
  'macOS|15.2',
  'Ubuntu Linux|24.04 LTS',
  'Linux|6.x',
  'Windows|11 23H2',
  'Windows 7|SP1',
  'macOS 11|Big Sur',
];

function computePosturePreview(posture: DevicePosture): {
  postureScore: number;
  trustLevel: 'trusted' | 'conditional' | 'untrusted';
  findings: string[];
} {
  let score = 100;
  const findings: string[] = [];

  if (!posture.diskEncrypted) {
    score -= 30;
    findings.push('Full-disk encryption is disabled (-30)');
  }
  if (!posture.antivirusActive) {
    score -= 25;
    findings.push('Endpoint antivirus protection is inactive (-25)');
  } else if (!posture.antivirusUpdated) {
    score -= 10;
    findings.push('Antivirus signatures are outdated (-10)');
  }

  if (posture.patchLevel === 'behind_30d') {
    score -= 15;
    findings.push('OS security patches are 30+ days behind (-15)');
  } else if (posture.patchLevel === 'critical_outdated') {
    score -= 30;
    findings.push('Critical OS security patches are missing (-30)');
  }

  if (!posture.firewallEnabled) {
    score -= 10;
    findings.push('Host firewall is disabled (-10)');
  }

  if (!posture.screenLockEnabled) {
    score -= 5;
    findings.push('Automatic screen lock is disabled (-5)');
  }

  if (!posture.managedDevice) {
    score -= 10;
    findings.push('Unmanaged BYOD device (-10)');
  }

  const osLower = `${posture.os} ${posture.osVersion}`.toLowerCase();
  const isEol =
    osLower.includes('windows 7') ||
    osLower.includes('windows 8') ||
    osLower.includes('macos 11') ||
    osLower.includes('android 10');
  if (isEol) {
    score -= 20;
    findings.push('End-of-life or unsupported OS version (-20)');
  }

  const postureScore = Math.max(0, Math.min(100, score));
  const trustLevel =
    postureScore >= 80 ? 'trusted' : postureScore >= 50 ? 'conditional' : 'untrusted';

  if (findings.length === 0) {
    findings.push('All endpoint posture checks passed.');
  }

  return { postureScore, trustLevel, findings };
}

function getTelemetryDetails(posture: DevicePosture, deviceId: string): SimulatedTelemetryDetails {
  const osLower = posture.os.toLowerCase();
  const volumeLabel = osLower.includes('win')
    ? 'BitLocker (TPM 2.0 · XTS-AES-256)'
    : osLower.includes('mac')
      ? 'FileVault 2 (APFS · XTS-AES-128)'
      : 'LUKS2 dm-crypt (AES-256-XTS)';

  const isEol =
    `${posture.os} ${posture.osVersion}`.toLowerCase().includes('windows 7') ||
    `${posture.os} ${posture.osVersion}`.toLowerCase().includes('windows 8') ||
    `${posture.os} ${posture.osVersion}`.toLowerCase().includes('macos 11') ||
    `${posture.os} ${posture.osVersion}`.toLowerCase().includes('android 10');

  const shortId = deviceId.slice(-6).toUpperCase();

  return {
    cipherSuite: posture.diskEncrypted ? volumeLabel : 'Unencrypted Raw Volume (Plaintext)',
    keyEscrow: posture.diskEncrypted ? `Escrowed · Vault Key #ZG-${shortId}` : 'Not Escrowed',
    buildChannel: isEol ? 'End-of-Life Lifecycle (Unsupported)' : 'Vendor Active Support Channel',
    cveAdvisory:
      posture.patchLevel === 'current'
        ? '0 Unpatched Critical Advisories'
        : posture.patchLevel === 'behind_30d'
          ? '3 Deferred Security Advisories (>30d)'
          : '11 Critical CVEs Pending Remediation',
    mdmAuthority: posture.managedDevice
      ? `ZeroGate MDM Profile · Agent #MDM-${shortId}`
      : 'Not Enrolled (Unmanaged BYOD)',
    certStatus: posture.managedDevice
      ? 'Valid SCEP Device Certificate (SHA-256)'
      : 'No Corporate Device Certificate',
  };
}

function phaseBadge(status: ProbeStatus) {
  if (status === 'running') {
    return (
      <span className="inline-flex items-center gap-1 text-[11px] font-mono font-semibold text-teal-800">
        <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
        PROBING
      </span>
    );
  }
  if (status === 'passed') {
    return (
      <span className="inline-flex items-center gap-1 text-[11px] font-mono font-semibold text-green-700">
        <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
        VERIFIED
      </span>
    );
  }
  if (status === 'flagged') {
    return (
      <span className="inline-flex items-center gap-1 text-[11px] font-mono font-semibold text-red-700">
        <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
        FLAGGED
      </span>
    );
  }
  return <span className="text-[11px] font-mono text-slate-400">READY</span>;
}

export function DevicePostureCheckModal({
  open,
  device,
  busy,
  onClose,
  onApplyPosture,
}: DevicePostureCheckModalProps) {
  const [draft, setDraft] = useState<DevicePosture | null>(null);
  const [scanning, setScanning] = useState(false);
  const [lastScannedAt, setLastScannedAt] = useState<number | null>(null);
  const [phaseStatuses, setPhaseStatuses] = useState<Record<CheckPhase, ProbeStatus>>({
    encryption: 'idle',
    os_patch: 'idle',
    mdm: 'idle',
  });
  const [keyEscrowConfirmed, setKeyEscrowConfirmed] = useState(true);

  useEffect(() => {
    if (!open || !device) return;
    setDraft({ ...device.posture });
    setScanning(false);
    setLastScannedAt(null);
    setKeyEscrowConfirmed(device.posture.diskEncrypted);
    setPhaseStatuses({
      encryption: device.posture.diskEncrypted ? 'passed' : 'flagged',
      os_patch:
        device.posture.patchLevel === 'current' &&
        !`${device.posture.os} ${device.posture.osVersion}`.toLowerCase().includes('windows 7') &&
        !`${device.posture.os} ${device.posture.osVersion}`.toLowerCase().includes('macos 11')
          ? 'passed'
          : 'flagged',
      mdm:
        device.posture.managedDevice &&
        device.posture.firewallEnabled &&
        device.posture.screenLockEnabled
          ? 'passed'
          : 'flagged',
    });
  }, [open, device]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, busy, onClose]);

  const preview = useMemo(() => {
    if (!draft) return null;
    return computePosturePreview(draft);
  }, [draft]);

  const telemetry = useMemo(() => {
    if (!draft || !device) return null;
    return getTelemetryDetails(draft, device.id);
  }, [draft, device]);

  if (!open || !device || !draft || !preview || !telemetry) return null;

  const isEolOs =
    `${draft.os} ${draft.osVersion}`.toLowerCase().includes('windows 7') ||
    `${draft.os} ${draft.osVersion}`.toLowerCase().includes('windows 8') ||
    `${draft.os} ${draft.osVersion}`.toLowerCase().includes('macos 11') ||
    `${draft.os} ${draft.osVersion}`.toLowerCase().includes('android 10');

  const osHealthy = draft.patchLevel === 'current' && !isEolOs;
  const mdmHealthy = draft.managedDevice && draft.firewallEnabled && draft.screenLockEnabled;
  const scoreDelta = preview.postureScore - device.postureScore;
  const hasChanges = JSON.stringify(draft) !== JSON.stringify(device.posture);

  function evaluatePhaseStatus(nextDraft: DevicePosture): Record<CheckPhase, ProbeStatus> {
    const nextOsLower = `${nextDraft.os} ${nextDraft.osVersion}`.toLowerCase();
    const nextIsEol =
      nextOsLower.includes('windows 7') ||
      nextOsLower.includes('windows 8') ||
      nextOsLower.includes('macos 11') ||
      nextOsLower.includes('android 10');
    return {
      encryption: nextDraft.diskEncrypted ? 'passed' : 'flagged',
      os_patch: nextDraft.patchLevel === 'current' && !nextIsEol ? 'passed' : 'flagged',
      mdm:
        nextDraft.managedDevice && nextDraft.firewallEnabled && nextDraft.screenLockEnabled
          ? 'passed'
          : 'flagged',
    };
  }

  function updateDraft(patch: Partial<DevicePosture>) {
    setDraft((prev) => {
      if (!prev) return prev;
      const next = { ...prev, ...patch };
      if (typeof patch.diskEncrypted === 'boolean') {
        setKeyEscrowConfirmed(patch.diskEncrypted);
      }
      setPhaseStatuses(evaluatePhaseStatus(next));
      return next;
    });
  }

  async function runSimulatedDeepScan() {
    if (scanning || !draft) return;
    const current = draft;
    const currentOsLower = `${current.os} ${current.osVersion}`.toLowerCase();
    const currentEol =
      currentOsLower.includes('windows 7') ||
      currentOsLower.includes('windows 8') ||
      currentOsLower.includes('macos 11') ||
      currentOsLower.includes('android 10');
    const currentOsHealthy = current.patchLevel === 'current' && !currentEol;

    setScanning(true);
    setPhaseStatuses({ encryption: 'running', os_patch: 'idle', mdm: 'idle' });

    await new Promise((r) => setTimeout(r, 260));
    setPhaseStatuses({
      encryption: current.diskEncrypted ? 'passed' : 'flagged',
      os_patch: 'running',
      mdm: 'idle',
    });

    await new Promise((r) => setTimeout(r, 280));
    setPhaseStatuses({
      encryption: current.diskEncrypted ? 'passed' : 'flagged',
      os_patch: currentOsHealthy ? 'passed' : 'flagged',
      mdm: 'running',
    });

    await new Promise((r) => setTimeout(r, 280));
    setPhaseStatuses(evaluatePhaseStatus(current));
    setLastScannedAt(Date.now());
    setScanning(false);
  }

  function applyPreset(preset: 'compliant' | 'byod' | 'high_risk' | 'reset') {
    if (!device || !draft) return;
    if (preset === 'reset') {
      setDraft({ ...device.posture });
      setKeyEscrowConfirmed(device.posture.diskEncrypted);
      setPhaseStatuses(evaluatePhaseStatus(device.posture));
      return;
    }

    if (preset === 'compliant') {
      updateDraft({
        os: isEolOs ? 'macOS' : draft.os,
        osVersion: isEolOs ? '15.2' : draft.osVersion,
        diskEncrypted: true,
        patchLevel: 'current',
        managedDevice: true,
        antivirusActive: true,
        antivirusUpdated: true,
        firewallEnabled: true,
        screenLockEnabled: true,
      });
      return;
    }

    if (preset === 'byod') {
      updateDraft({
        os: isEolOs ? 'macOS' : draft.os,
        osVersion: isEolOs ? '15.2' : draft.osVersion,
        diskEncrypted: true,
        patchLevel: 'behind_30d',
        managedDevice: false,
        antivirusActive: true,
        antivirusUpdated: true,
        firewallEnabled: true,
        screenLockEnabled: true,
      });
      return;
    }

    updateDraft({
      os: 'Windows 7',
      osVersion: 'SP1',
      diskEncrypted: false,
      patchLevel: 'critical_outdated',
      managedDevice: false,
      antivirusActive: false,
      antivirusUpdated: false,
      firewallEnabled: false,
      screenLockEnabled: false,
    });
  }

  async function handleCommitToServer() {
    if (!draft) return;
    await onApplyPosture(draft);
    onClose();
  }

  const trustColor =
    preview.trustLevel === 'trusted'
      ? 'text-green-700 border-green-300 bg-green-50'
      : preview.trustLevel === 'conditional'
        ? 'text-amber-800 border-amber-300 bg-amber-50'
        : 'text-red-700 border-red-300 bg-red-50';

  const currentOsValue = `${draft.os}|${draft.osVersion}`;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-3 sm:p-6"
      role="dialog"
      aria-modal="true"
      aria-labelledby="posture-check-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-5xl max-h-[92vh] flex flex-col overflow-hidden shadow-xl">
        {/* Header */}
        <div className="px-5 sm:px-6 py-4 border-b border-slate-200 flex items-start justify-between gap-4 shrink-0">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2
                id="posture-check-modal-title"
                className="font-display text-base sm:text-lg font-bold text-slate-900"
              >
                Advanced Device Posture Verification
              </h2>
              <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
                SIMULATED AGENT
              </span>
            </div>
            <p className="text-xs text-slate-500">
              Endpoint: <span className="font-semibold text-slate-800">{device.name}</span>
              {' · '}
              Fingerprint: <span className="font-mono text-slate-700">{device.fingerprint}</span>
            </p>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            aria-label="Close device posture check modal"
            className="p-2 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-lg transition-colors shrink-0 disabled:opacity-50"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        {/* Preset & Deep Scan Toolbar */}
        <div className="px-5 sm:px-6 py-3 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 shrink-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider">
              Presets
            </span>
            <button
              type="button"
              disabled={busy || scanning}
              onClick={() => applyPreset('compliant')}
              className="px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-100 disabled:opacity-50"
            >
              Enterprise Compliant
            </button>
            <button
              type="button"
              disabled={busy || scanning}
              onClick={() => applyPreset('byod')}
              className="px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-100 disabled:opacity-50"
            >
              BYOD Unmanaged
            </button>
            <button
              type="button"
              disabled={busy || scanning}
              onClick={() => applyPreset('high_risk')}
              className="px-2.5 py-1.5 text-xs font-medium text-red-700 bg-white border border-red-200 rounded-md hover:bg-red-50 disabled:opacity-50"
            >
              High-Risk Endpoint
            </button>
            {hasChanges && (
              <button
                type="button"
                disabled={busy || scanning}
                onClick={() => applyPreset('reset')}
                className="px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900"
              >
                Reset
              </button>
            )}
          </div>

          <button
            type="button"
            disabled={busy || scanning}
            onClick={runSimulatedDeepScan}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-teal-800 hover:bg-teal-900 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} aria-hidden="true" />
            {scanning ? 'Running Hardware & MDM Probes...' : 'Run Deep Posture Check'}
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-5 sm:p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left: 3 Verification Pillars */}
          <div className="lg:col-span-7 space-y-4">
            {/* 1. Disk Encryption Verification */}
            <section className="border border-slate-200 rounded-xl p-4 space-y-3 bg-white">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-2.5">
                  <HardDrive className="w-4 h-4 text-slate-700 mt-0.5 shrink-0" aria-hidden="true" />
                  <div>
                    <h3 className="font-display text-sm font-semibold text-slate-900">
                      1. Disk Encryption Verification
                    </h3>
                    <p className="text-xs text-slate-500">
                      Checks FileVault, BitLocker TPM, or LUKS volume encryption &amp; key escrow
                    </p>
                  </div>
                </div>
                {phaseBadge(phaseStatuses.encryption)}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 space-y-1">
                  <p className="text-[11px] font-medium text-slate-500">Detected Volume Cipher</p>
                  <p className="text-xs font-mono font-medium text-slate-900">
                    {telemetry.cipherSuite}
                  </p>
                </div>
                <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 space-y-1">
                  <p className="text-[11px] font-medium text-slate-500">Recovery Key Escrow</p>
                  <p className="text-xs font-mono font-medium text-slate-900">
                    {keyEscrowConfirmed ? telemetry.keyEscrow : 'Not Escrowed'}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-slate-100">
                <div className="text-xs text-slate-600">
                  Policy impact:{' '}
                  <span className="font-mono font-semibold text-slate-900">
                    {draft.diskEncrypted ? '0 pts (Compliant)' : '-30 pts (Blocks restricted apps)'}
                  </span>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={draft.diskEncrypted}
                  disabled={busy || scanning}
                  onClick={() => updateDraft({ diskEncrypted: !draft.diskEncrypted })}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-md border transition-colors ${
                    draft.diskEncrypted
                      ? 'bg-green-50 text-green-800 border-green-300 hover:bg-green-100'
                      : 'bg-red-50 text-red-800 border-red-300 hover:bg-red-100'
                  }`}
                >
                  {draft.diskEncrypted ? 'Encryption Active' : 'Encryption Disabled'}
                </button>
              </div>
            </section>

            {/* 2. OS & Patch Level Verification */}
            <section className="border border-slate-200 rounded-xl p-4 space-y-3 bg-white">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-2.5">
                  <Laptop className="w-4 h-4 text-slate-700 mt-0.5 shrink-0" aria-hidden="true" />
                  <div>
                    <h3 className="font-display text-sm font-semibold text-slate-900">
                      2. OS &amp; Patch Level Verification
                    </h3>
                    <p className="text-xs text-slate-500">
                      Audits OS vendor support lifecycle and security patch currency
                    </p>
                  </div>
                </div>
                {phaseBadge(phaseStatuses.os_patch)}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label htmlFor="modal-os-select" className="text-xs font-medium text-slate-700">
                    Operating System &amp; Build
                  </label>
                  <select
                    id="modal-os-select"
                    disabled={busy || scanning}
                    value={currentOsValue}
                    onChange={(e) => {
                      const [os, osVersion] = e.target.value.split('|');
                      updateDraft({ os, osVersion });
                    }}
                    className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
                  >
                    <option value="macOS|15.2">macOS 15.2 (Supported)</option>
                    <option value="Ubuntu Linux|24.04 LTS">Ubuntu Linux 24.04 LTS (Supported)</option>
                    <option value="Linux|6.x">Linux 6.x (Supported)</option>
                    <option value="Windows|11 23H2">Windows 11 23H2 (Supported)</option>
                    <option value="Windows 7|SP1">Windows 7 SP1 (End-of-Life -20)</option>
                    <option value="macOS 11|Big Sur">macOS 11 Big Sur (Unsupported -20)</option>
                    {!SUPPORTED_OS_OPTIONS.includes(currentOsValue) && (
                      <option value={currentOsValue}>
                        {draft.os} {draft.osVersion}
                      </option>
                    )}
                  </select>
                </div>

                <div className="space-y-1">
                  <label htmlFor="modal-patch-select" className="text-xs font-medium text-slate-700">
                    Security Patch Status
                  </label>
                  <select
                    id="modal-patch-select"
                    disabled={busy || scanning}
                    value={draft.patchLevel}
                    onChange={(e) => updateDraft({ patchLevel: e.target.value as PatchLevel })}
                    className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
                  >
                    <option value="current">Current Security Patches (0)</option>
                    <option value="behind_30d">30+ Days Behind (-15)</option>
                    <option value="critical_outdated">Critical Patches Missing (-30)</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 space-y-1">
                  <p className="text-[11px] font-medium text-slate-500">Support Lifecycle</p>
                  <p className={`text-xs font-mono font-medium ${isEolOs ? 'text-red-700' : 'text-slate-900'}`}>
                    {telemetry.buildChannel}
                  </p>
                </div>
                <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 space-y-1">
                  <p className="text-[11px] font-medium text-slate-500">Patch &amp; CVE Audit</p>
                  <p
                    className={`text-xs font-mono font-medium ${
                      draft.patchLevel === 'current' ? 'text-green-700' : 'text-amber-800'
                    }`}
                  >
                    {telemetry.cveAdvisory}
                  </p>
                </div>
              </div>
            </section>

            {/* 3. MDM Enrollment & Endpoint Hardening Validation */}
            <section className="border border-slate-200 rounded-xl p-4 space-y-3 bg-white">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-2.5">
                  <Smartphone className="w-4 h-4 text-slate-700 mt-0.5 shrink-0" aria-hidden="true" />
                  <div>
                    <h3 className="font-display text-sm font-semibold text-slate-900">
                      3. MDM Enrollment &amp; Compliance Validation
                    </h3>
                    <p className="text-xs text-slate-500">
                      Validates corporate MDM profile enrollment, device certificate, and local controls
                    </p>
                  </div>
                </div>
                {phaseBadge(phaseStatuses.mdm)}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 space-y-1">
                  <p className="text-[11px] font-medium text-slate-500">MDM Enrollment Profile</p>
                  <p className="text-xs font-mono font-medium text-slate-900">
                    {telemetry.mdmAuthority}
                  </p>
                </div>
                <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 space-y-1">
                  <p className="text-[11px] font-medium text-slate-500">Device Identity Cert</p>
                  <p className="text-xs font-mono font-medium text-slate-900">
                    {telemetry.certStatus}
                  </p>
                </div>
              </div>

              <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg px-3.5">
                {[
                  {
                    id: 'modal-mdm-managed',
                    label: 'Corporate MDM Enrolled (-10 if unmanaged BYOD)',
                    checked: draft.managedDevice,
                    onToggle: () => updateDraft({ managedDevice: !draft.managedDevice }),
                  },
                  {
                    id: 'modal-mdm-screenlock',
                    label: 'Automatic Screen Lock Enforced (-5 if disabled)',
                    checked: draft.screenLockEnabled,
                    onToggle: () => updateDraft({ screenLockEnabled: !draft.screenLockEnabled }),
                  },
                  {
                    id: 'modal-mdm-firewall',
                    label: 'Host Firewall Policy Active (-10 if disabled)',
                    checked: draft.firewallEnabled,
                    onToggle: () => updateDraft({ firewallEnabled: !draft.firewallEnabled }),
                  },
                  {
                    id: 'modal-mdm-av',
                    label: 'Endpoint EDR / Antivirus Active (-25 if inactive)',
                    checked: draft.antivirusActive,
                    onToggle: () => updateDraft({ antivirusActive: !draft.antivirusActive }),
                  },
                ].map((item) => (
                  <div key={item.id} className="py-2.5 flex items-center justify-between gap-3">
                    <label htmlFor={item.id} className="text-xs font-medium text-slate-800">
                      {item.label}
                    </label>
                    <button
                      id={item.id}
                      type="button"
                      role="switch"
                      aria-checked={item.checked}
                      disabled={busy || scanning}
                      onClick={item.onToggle}
                      className={`px-2.5 py-1 text-xs font-semibold rounded-md border transition-colors whitespace-nowrap shrink-0 ${
                        item.checked
                          ? 'bg-green-50 text-green-800 border-green-300 hover:bg-green-100'
                          : 'bg-red-50 text-red-800 border-red-300 hover:bg-red-100'
                      }`}
                    >
                      {item.checked ? 'Verified' : 'Missing'}
                    </button>
                  </div>
                ))}
              </div>
            </section>
          </div>

          {/* Right: Live Posture Score & Findings Preview */}
          <aside className="lg:col-span-5 space-y-4 bg-slate-50 border border-slate-200 rounded-xl p-5">
            <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-4">
              <div>
                <p className="text-xs font-medium text-slate-500">Projected Posture Score</p>
                <div className="flex items-baseline gap-2 mt-1">
                  <span className="text-3xl font-mono font-bold text-slate-900">
                    {preview.postureScore}
                  </span>
                  <span className="text-sm font-mono text-slate-500">/100</span>
                  {scoreDelta !== 0 && (
                    <span
                      className={`text-xs font-mono font-semibold ${
                        scoreDelta > 0 ? 'text-green-700' : 'text-red-700'
                      }`}
                    >
                      ({scoreDelta > 0 ? `+${scoreDelta}` : scoreDelta} vs saved)
                    </span>
                  )}
                </div>
              </div>
              <span
                className={`px-2.5 py-1 text-xs font-semibold capitalize border rounded-md ${trustColor}`}
              >
                {preview.trustLevel}
              </span>
            </div>

            {/* 3-Check Summary Matrix */}
            <div className="space-y-2">
              <p className="text-xs font-semibold text-slate-900">Verification Summary</p>
              <div className="space-y-1.5 text-xs">
                <div className="flex items-center justify-between bg-white border border-slate-200 rounded-lg px-3 py-2">
                  <span className="text-slate-700">Disk Encryption</span>
                  <span
                    className={`font-mono font-semibold ${
                      draft.diskEncrypted ? 'text-green-700' : 'text-red-700'
                    }`}
                  >
                    {draft.diskEncrypted ? 'PASS' : 'FAIL (-30)'}
                  </span>
                </div>
                <div className="flex items-center justify-between bg-white border border-slate-200 rounded-lg px-3 py-2">
                  <span className="text-slate-700">OS &amp; Patch Currency</span>
                  <span
                    className={`font-mono font-semibold ${
                      osHealthy ? 'text-green-700' : 'text-red-700'
                    }`}
                  >
                    {osHealthy ? 'PASS' : 'FAIL'}
                  </span>
                </div>
                <div className="flex items-center justify-between bg-white border border-slate-200 rounded-lg px-3 py-2">
                  <span className="text-slate-700">MDM &amp; Host Controls</span>
                  <span
                    className={`font-mono font-semibold ${
                      mdmHealthy ? 'text-green-700' : 'text-amber-800'
                    }`}
                  >
                    {mdmHealthy ? 'PASS' : 'ATTENTION'}
                  </span>
                </div>
              </div>
            </div>

            {/* Itemized Findings */}
            <div className="space-y-2 border-t border-slate-200 pt-4">
              <div className="flex items-center gap-1.5">
                {preview.trustLevel === 'trusted' ? (
                  <ShieldCheck className="w-4 h-4 text-green-700" aria-hidden="true" />
                ) : (
                  <ShieldAlert className="w-4 h-4 text-amber-700" aria-hidden="true" />
                )}
                <p className="text-xs font-semibold text-slate-900">
                  Policy Engine Findings ({preview.findings.length})
                </p>
              </div>
              <ul className="space-y-1.5 text-xs text-slate-700 bg-white border border-slate-200 rounded-lg p-3">
                {preview.findings.map((finding) => (
                  <li key={finding} className="leading-relaxed">
                    · {finding}
                  </li>
                ))}
              </ul>
            </div>

            {lastScannedAt && (
              <p className="text-[11px] font-mono text-slate-500">
                Simulated telemetry probe completed at{' '}
                {new Date(lastScannedAt).toLocaleTimeString()}.
              </p>
            )}
          </aside>
        </div>

        {/* Footer */}
        <div className="px-5 sm:px-6 py-3.5 border-t border-slate-200 bg-white flex flex-wrap items-center justify-between gap-3 shrink-0">
          <p className="text-xs text-slate-500">
            Applying updates recalculates device trust on the server Policy Enforcement Point and logs an audit hash.
          </p>
          <div className="flex items-center gap-2 ml-auto">
            <button
              type="button"
              disabled={busy}
              onClick={onClose}
              className="px-3.5 py-2 text-xs font-medium text-slate-700 border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={busy || scanning}
              onClick={handleCommitToServer}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50"
            >
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              {busy ? 'Syncing Posture...' : 'Apply & Sync Posture'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
