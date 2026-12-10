import type {
  AccessContext,
  DevicePosture,
  PolicyEvaluationResult,
  PublicUser,
  RegisteredDevice,
  RiskFactor,
  ZeroGateSession,
  ZeroTrustPolicy,
} from '../shared/types';

export function assessDevicePosture(posture: DevicePosture): {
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
  if (osLower.includes('windows 7') || osLower.includes('windows 8') || osLower.includes('macos 11') || osLower.includes('android 10')) {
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

export function assessRiskScore(params: {
  user: Pick<PublicUser, 'role' | 'failedLoginAttempts'>;
  session: Pick<ZeroGateSession, 'authMethods'>;
  device: Pick<RegisteredDevice, 'postureScore' | 'posture'> | null;
  context: AccessContext;
  policy: ZeroTrustPolicy;
}): { riskScore: number; factors: RiskFactor[] } {
  const factors: RiskFactor[] = [];
  let risk = 0;

  if (!params.device) {
    risk += 45;
    factors.push({
      signal: 'UNREGISTERED_DEVICE',
      points: 45,
      severity: 'high',
      detail: 'No registered device posture telemetry attached to request.',
    });
  } else {
    const postureDeficit = Math.round((100 - params.device.postureScore) * 0.55);
    if (postureDeficit > 0) {
      risk += postureDeficit;
      factors.push({
        signal: 'DEVICE_POSTURE_DEFICIT',
        points: postureDeficit,
        severity: postureDeficit >= 25 ? 'high' : postureDeficit >= 12 ? 'medium' : 'low',
        detail: `Device posture score ${params.device.postureScore}/100 added ${postureDeficit} risk points.`,
      });
    }
  }

  const hasMfa = params.session.authMethods.some((m) =>
    ['totp', 'webauthn', 'webauthn_simulated', 'mtls_cert_simulated'].includes(m),
  );
  if (!hasMfa) {
    risk += 20;
    factors.push({
      signal: 'MISSING_STRONG_MFA',
      points: 20,
      severity: 'high',
      detail: 'Session lacks verified second-factor authentication.',
    });
  }

  if (params.user.failedLoginAttempts > 0) {
    const pts = Math.min(20, params.user.failedLoginAttempts * 5);
    risk += pts;
    factors.push({
      signal: 'RECENT_FAILED_LOGINS',
      points: pts,
      severity: pts >= 15 ? 'high' : 'medium',
      detail: `${params.user.failedLoginAttempts} recent failed login attempt(s).`,
    });
  }

  if (params.user.role === 'contractor') {
    risk += 8;
    factors.push({
      signal: 'EXTERNAL_CONTRACTOR_BASELINE',
      points: 8,
      severity: 'low',
      detail: 'Third-party contractor identity carries +8 baseline risk.',
    });
  }

  if (params.context.isNewLocation) {
    risk += 18;
    factors.push({
      signal: 'NEW_GEO_LOCATION',
      points: 18,
      severity: 'medium',
      detail: `Unfamiliar location detected (${params.context.city}, ${params.context.country}).`,
    });
  }

  if (params.context.isTorOrVpn) {
    risk += 25;
    factors.push({
      signal: 'ANONYMIZER_OR_UNTRUSTED_VPN',
      points: 25,
      severity: 'high',
      detail: `Connection originates from anonymizer / untrusted exit IP (${params.context.ipAddress}).`,
    });
  }

  if (!params.policy.allowedCountries.includes(params.context.country)) {
    risk += 30;
    factors.push({
      signal: 'DISALLOWED_COUNTRY',
      points: 30,
      severity: 'high',
      detail: `Country "${params.context.country}" is outside policy allowlist [${params.policy.allowedCountries.join(', ')}].`,
    });
  }

  if (params.policy.businessHoursOnly && (params.context.hourUtc < 7 || params.context.hourUtc > 20)) {
    risk += 15;
    factors.push({
      signal: 'OFF_HOURS_ACCESS',
      points: 15,
      severity: 'medium',
      detail: `Access at ${String(params.context.hourUtc).padStart(2, '0')}:00 UTC is outside business hours (07:00–20:00 UTC).`,
    });
  }

  const riskScore = Math.max(0, Math.min(100, risk));
  return { riskScore, factors };
}

export function evaluateZeroTrustPolicy(params: {
  user: Pick<PublicUser, 'role' | 'failedLoginAttempts'>;
  session: Pick<ZeroGateSession, 'authMethods' | 'stepUpRequired'>;
  device: RegisteredDevice | null;
  context: AccessContext;
  policy: ZeroTrustPolicy;
  hasApprovedAppGrant?: boolean;
  nowMs?: number;
}): PolicyEvaluationResult {
  const nowMs = params.nowMs ?? Date.now();
  const postureScore = params.device ? params.device.postureScore : 0;
  const trustLevel = params.device ? params.device.trustLevel : 'untrusted';

  const { riskScore, factors } = assessRiskScore({
    user: params.user,
    session: params.session,
    device: params.device,
    context: params.context,
    policy: params.policy,
  });

  const denyReasons: string[] = [];

  if (!params.policy.enabled) {
    denyReasons.push(`Policy "${params.policy.name}" is disabled (deny by default).`);
  }
  if (!params.policy.allowedRoles.includes(params.user.role) && !params.hasApprovedAppGrant) {
    denyReasons.push(`RBAC blocked: role "${params.user.role}" is not permitted by ${params.policy.name}.`);
  }
  if (!params.device) {
    denyReasons.push('No registered endpoint device bound to this session.');
  } else {
    if (params.policy.requireManagedDevice && !params.device.posture.managedDevice) {
      denyReasons.push('ABAC blocked: policy requires a corporate-managed device.');
    }
    if (params.policy.requireDiskEncryption && !params.device.posture.diskEncrypted) {
      denyReasons.push('Posture blocked: full-disk encryption is required.');
    }
    if (params.policy.requireAntivirus && !params.device.posture.antivirusActive) {
      denyReasons.push('Posture blocked: active endpoint antivirus is required.');
    }
    if (params.device.postureScore < params.policy.minPostureScore) {
      denyReasons.push(
        `Device posture ${params.device.postureScore}/100 is below policy minimum ${params.policy.minPostureScore}/100.`,
      );
    }
  }

  if (!params.policy.allowedCountries.includes(params.context.country)) {
    denyReasons.push(`Context blocked: country ${params.context.country} is not in allowed regions.`);
  }

  if (riskScore >= params.policy.denyRiskThreshold) {
    denyReasons.push(
      `Risk score ${riskScore}/100 reached or exceeded deny threshold (${params.policy.denyRiskThreshold}/100).`,
    );
  }

  if (denyReasons.length > 0) {
    return {
      decision: 'deny',
      riskScore,
      postureScore,
      trustLevel,
      matchedPolicyId: params.policy.id,
      matchedPolicyName: params.policy.name,
      reasons: denyReasons,
      riskFactors: factors,
      evaluatedAt: nowMs,
      revokedSession: riskScore >= params.policy.denyRiskThreshold,
      stepUpTriggered: false,
    };
  }

  if (riskScore >= params.policy.stepUpRiskThreshold || params.session.stepUpRequired) {
    return {
      decision: 'require_mfa',
      riskScore,
      postureScore,
      trustLevel,
      matchedPolicyId: params.policy.id,
      matchedPolicyName: params.policy.name,
      reasons: [
        `Risk score ${riskScore}/100 reached step-up MFA threshold (${params.policy.stepUpRiskThreshold}/100). Re-verify MFA to continue.`,
      ],
      riskFactors: factors,
      evaluatedAt: nowMs,
      revokedSession: false,
      stepUpTriggered: true,
    };
  }

  return {
    decision: 'allow',
    riskScore,
    postureScore,
    trustLevel,
    matchedPolicyId: params.policy.id,
    matchedPolicyName: params.policy.name,
    reasons: [
      `Access permitted under ${params.policy.name} (posture ${postureScore}/100, risk ${riskScore}/100).`,
    ],
    riskFactors: factors,
    evaluatedAt: nowMs,
    revokedSession: false,
    stepUpTriggered: false,
  };
}
