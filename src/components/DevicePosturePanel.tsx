import { useState } from 'react';
import { ClipboardCheck, Laptop, ShieldAlert, ShieldCheck, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import { detectBrowserEnvironment } from '../utils/deviceFingerprint';
import { DevicePostureCheckModal } from './DevicePostureCheckModal';
import type { DevicePosture, PatchLevel, RegisteredDevice } from '../../shared/types';

interface DevicePosturePanelProps {
  devices: RegisteredDevice[];
  selectedDeviceId: string | null;
  onSelectDevice: (id: string) => void;
  onDevicesChanged: () => Promise<void>;
  onError: (msg: string) => void;
  onStatus: (msg: string) => void;
}

export function DevicePosturePanel({
  devices,
  selectedDeviceId,
  onSelectDevice,
  onDevicesChanged,
  onError,
  onStatus,
}: DevicePosturePanelProps) {
  const [busy, setBusy] = useState(false);
  const [checkModalOpen, setCheckModalOpen] = useState(false);
  const detected = detectBrowserEnvironment();
  const activeDevice = devices.find((d) => d.id === selectedDeviceId) || devices[0] || null;

  async function handleRegisterCurrentBrowser() {
    setBusy(true);
    try {
      const res = await api.registerDevice(detected);
      onSelectDevice(res.device.id);
      onStatus(`Registered endpoint "${res.device.name}" (${res.device.postureScore}/100).`);
      await onDevicesChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to register device.');
    } finally {
      setBusy(false);
    }
  }

  async function handlePatchPosture(patch: Partial<DevicePosture>) {
    if (!activeDevice) return;
    setBusy(true);
    try {
      const res = await api.updateDevicePosture(activeDevice.id, patch);
      onStatus(
        `Endpoint Security Agent updated "${res.device.name}" -> Posture ${res.device.postureScore}/100 (${res.device.trustLevel}).`,
      );
      await onDevicesChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to update endpoint posture.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Device Registration & Browser Telemetry Bar */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <h2 className="font-display text-sm font-semibold text-slate-900">
            Detected Browser Telemetry &amp; Endpoint Registration
          </h2>
          <p className="text-xs text-slate-600">
            OS: <span className="font-mono text-slate-900">{detected.posture.os} {detected.posture.osVersion}</span>
            {' · '}
            Browser: <span className="font-mono text-slate-900">{detected.posture.browser} {detected.posture.browserVersion}</span>
            {' · '}
            Fingerprint: <span className="font-mono text-slate-900">{detected.fingerprint}</span>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          {activeDevice && (
            <button
              type="button"
              disabled={busy}
              onClick={() => setCheckModalOpen(true)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-teal-800 bg-teal-50 border border-teal-200 rounded-lg hover:bg-teal-100 disabled:opacity-50 whitespace-nowrap"
            >
              <ClipboardCheck className="w-3.5 h-3.5" aria-hidden="true" />
              Advanced Posture Check
            </button>
          )}
          <button
            type="button"
            disabled={busy}
            onClick={handleRegisterCurrentBrowser}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
          >
            <Laptop className="w-3.5 h-3.5" aria-hidden="true" />
            Register Current Browser Device
          </button>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Registered Devices + Posture Score */}
        <section className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-5">
          <div className="flex items-center justify-between border-b border-slate-100 pb-3">
            <div>
              <h2 className="font-display text-sm font-semibold text-slate-900">
                Registered Endpoints &amp; Device Trust
              </h2>
              <p className="text-xs text-slate-500">Select an endpoint to inspect or evaluate posture</p>
            </div>
            <span className="text-xs font-mono text-slate-500 whitespace-nowrap shrink-0">{devices.length} registered</span>
          </div>

          {devices.length === 0 ? (
            <div className="py-6 text-center space-y-3">
              <p className="text-xs text-slate-500">No devices registered for this identity yet.</p>
              <button
                type="button"
                onClick={handleRegisterCurrentBrowser}
                className="px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg"
              >
                Register This Device
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              {devices.map((dev) => {
                const selected = activeDevice?.id === dev.id;
                const trustColor =
                  dev.trustLevel === 'trusted'
                    ? 'text-green-700'
                    : dev.trustLevel === 'conditional'
                      ? 'text-amber-700'
                      : 'text-red-700';

                return (
                  <button
                    key={dev.id}
                    type="button"
                    onClick={() => onSelectDevice(dev.id)}
                    className={`w-full text-left p-4 rounded-lg border transition-colors ${
                      selected
                        ? 'border-slate-900 bg-slate-50'
                        : 'border-slate-200 bg-white hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-4">
                      <div className="min-w-0">
                        <p className="text-sm font-semibold text-slate-900 truncate">{dev.name}</p>
                        <p className="text-xs text-slate-600 mt-0.5">
                          {dev.posture.os} {dev.posture.osVersion} · {dev.posture.browser} {dev.posture.browserVersion}
                        </p>
                        <p className="text-xs font-mono text-slate-500 mt-0.5">{dev.fingerprint}</p>
                      </div>
                      <div className="text-right shrink-0">
                        <p className="text-base font-mono font-bold text-slate-900">
                          {dev.postureScore}/100
                        </p>
                        <p className={`text-xs font-semibold capitalize ${trustColor}`}>
                          {dev.trustLevel}
                        </p>
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          {activeDevice && (
            <div className="border-t border-slate-200 pt-4 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {activeDevice.trustLevel === 'trusted' ? (
                    <ShieldCheck className="w-4 h-4 text-green-700" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="w-4 h-4 text-amber-700" aria-hidden="true" />
                  )}
                  <h3 className="text-xs font-semibold text-slate-900">
                    Posture Assessment Findings ({activeDevice.postureScore}/100)
                  </h3>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => setCheckModalOpen(true)}
                  className="text-xs font-semibold text-teal-800 hover:underline whitespace-nowrap"
                >
                  Inspect &amp; Verify →
                </button>
              </div>
              <ul className="space-y-1 text-xs text-slate-600">
                {activeDevice.findings.map((finding) => (
                  <li key={finding}>· {finding}</li>
                ))}
              </ul>
            </div>
          )}
        </section>

        {/* Right: Simulated Endpoint Security Agent */}
        <section className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-5">
          <div className="flex items-center justify-between gap-3 border-b border-slate-100 pb-3">
            <div>
              <div className="flex items-center gap-2">
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Endpoint Security Agent
                </h2>
                <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
                  SIMULATED
                </span>
              </div>
              <p className="text-xs text-slate-500">
                Adjust OS, disk encryption, antivirus, and patch posture to observe live Zero Trust scoring
              </p>
            </div>
            {activeDevice && (
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  const osLower = `${activeDevice.posture.os} ${activeDevice.posture.osVersion}`.toLowerCase();
                  const isEol =
                    osLower.includes('windows 7') ||
                    osLower.includes('windows 8') ||
                    osLower.includes('macos 11') ||
                    osLower.includes('android 10');
                  handlePatchPosture({
                    ...(isEol ? { os: 'macOS', osVersion: '15.2' } : {}),
                    diskEncrypted: true,
                    antivirusActive: true,
                    antivirusUpdated: true,
                    patchLevel: 'current',
                    firewallEnabled: true,
                    screenLockEnabled: true,
                    managedDevice: true,
                  });
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-lg hover:bg-slate-50 whitespace-nowrap"
              >
                <RefreshCw className="w-3 h-3" aria-hidden="true" />
                Restore Healthy
              </button>
            )}
          </div>

          {!activeDevice ? (
            <p className="text-xs text-slate-500">Select or register a device to control agent telemetry.</p>
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label htmlFor="agent-os" className="text-xs font-medium text-slate-700">
                    Operating System
                  </label>
                  <select
                    id="agent-os"
                    disabled={busy}
                    value={`${activeDevice.posture.os}|${activeDevice.posture.osVersion}`}
                    onChange={(e) => {
                      const [os, osVersion] = e.target.value.split('|');
                      handlePatchPosture({ os, osVersion });
                    }}
                    className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
                  >
                    <option value="macOS|15.2">macOS 15.2 (Supported)</option>
                    <option value="Ubuntu Linux|24.04 LTS">Ubuntu Linux 24.04 LTS (Supported)</option>
                    <option value="Linux|6.x">Linux 6.x (Supported)</option>
                    <option value="Windows|11 23H2">Windows 11 23H2 (Supported)</option>
                    <option value="Windows 7|SP1">Windows 7 SP1 (End-of-Life)</option>
                    <option value="macOS 11|Big Sur">macOS 11 Big Sur (Unsupported)</option>
                    {![
                      'macOS|15.2',
                      'Ubuntu Linux|24.04 LTS',
                      'Linux|6.x',
                      'Windows|11 23H2',
                      'Windows 7|SP1',
                      'macOS 11|Big Sur',
                    ].includes(`${activeDevice.posture.os}|${activeDevice.posture.osVersion}`) && (
                      <option value={`${activeDevice.posture.os}|${activeDevice.posture.osVersion}`}>
                        {activeDevice.posture.os} {activeDevice.posture.osVersion}
                      </option>
                    )}
                  </select>
                </div>

                <div className="space-y-1">
                  <label htmlFor="agent-patch" className="text-xs font-medium text-slate-700">
                    OS Patch Level
                  </label>
                  <select
                    id="agent-patch"
                    disabled={busy}
                    value={activeDevice.posture.patchLevel}
                    onChange={(e) => handlePatchPosture({ patchLevel: e.target.value as PatchLevel })}
                    className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
                  >
                    <option value="current">Current Security Patches</option>
                    <option value="behind_30d">30+ Days Behind (-15)</option>
                    <option value="critical_outdated">Critical Patches Missing (-30)</option>
                  </select>
                </div>
              </div>

              <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg px-4">
                {[
                  {
                    id: 'toggle-encryption',
                    label: 'Full-Disk Encryption (FileVault / BitLocker / LUKS)',
                    value: activeDevice.posture.diskEncrypted,
                    onToggle: () => handlePatchPosture({ diskEncrypted: !activeDevice.posture.diskEncrypted }),
                  },
                  {
                    id: 'toggle-av',
                    label: 'Endpoint Antivirus / EDR Running',
                    value: activeDevice.posture.antivirusActive,
                    onToggle: () => handlePatchPosture({ antivirusActive: !activeDevice.posture.antivirusActive }),
                  },
                  {
                    id: 'toggle-av-sigs',
                    label: 'Antivirus Signatures Up to Date',
                    value: activeDevice.posture.antivirusUpdated,
                    onToggle: () => handlePatchPosture({ antivirusUpdated: !activeDevice.posture.antivirusUpdated }),
                  },
                  {
                    id: 'toggle-firewall',
                    label: 'Host Firewall Enabled',
                    value: activeDevice.posture.firewallEnabled,
                    onToggle: () => handlePatchPosture({ firewallEnabled: !activeDevice.posture.firewallEnabled }),
                  },
                  {
                    id: 'toggle-managed',
                    label: 'Corporate MDM Managed Device',
                    value: activeDevice.posture.managedDevice,
                    onToggle: () => handlePatchPosture({ managedDevice: !activeDevice.posture.managedDevice }),
                  },
                ].map((ctrl) => (
                  <div key={ctrl.id} className="py-3 flex items-center justify-between gap-4">
                    <label htmlFor={ctrl.id} className="text-xs font-medium text-slate-800">
                      {ctrl.label}
                    </label>
                    <button
                      id={ctrl.id}
                      type="button"
                      role="switch"
                      aria-checked={ctrl.value}
                      disabled={busy}
                      onClick={ctrl.onToggle}
                      className={`px-3 py-1 text-xs font-semibold rounded-md border transition-colors whitespace-nowrap shrink-0 ${
                        ctrl.value
                          ? 'bg-green-50 text-green-800 border-green-300 hover:bg-green-100'
                          : 'bg-red-50 text-red-800 border-red-300 hover:bg-red-100'
                      }`}
                    >
                      {ctrl.value ? 'Enabled' : 'Disabled'}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>

      <DevicePostureCheckModal
        open={checkModalOpen}
        device={activeDevice}
        busy={busy}
        onClose={() => setCheckModalOpen(false)}
        onApplyPosture={handlePatchPosture}
      />
    </div>
  );
}
