export type FlowLens = 'full' | 'pep' | 'secops';
export type PacketScenario = 'allow' | 'step_up' | 'deny';
export type PlaneKind = 'edge' | 'control' | 'data' | 'secops';
export type VerdictTag = 'PASS' | 'CHALLENGE' | 'BLOCK' | 'LOG' | 'IDLE';

export type ArchitectureNodeId =
  | 'identity_endpoint'
  | 'perimeter_fw_dns'
  | 'pep_gateway'
  | 'policy_engine'
  | 'policy_admin'
  | 'ztna_proxy_sdp'
  | 'dlp_threat_engine'
  | 'audit_siem';

export interface ArchitectureNodeSpec {
  id: ArchitectureNodeId;
  title: string;
  shortLabel: string;
  plane: PlaneKind;
  planeLabel: string;
  implementation: 'REAL' | 'HYBRID' | 'SIMULATED';
  moduleRef: string;
  summary: string;
  inputs: string[];
  outputs: string[];
  productionEquivalent: string;
  lenses: FlowLens[];
  gridCol: 1 | 2 | 3 | 4;
  gridRow: 1 | 2;
}

export interface FlowTraceStep {
  stepNumber: number;
  nodeId: ArchitectureNodeId;
  title: string;
  verdict: VerdictTag;
  detail: string;
}

export const ARCHITECTURE_NODES: ArchitectureNodeSpec[] = [
  {
    id: 'identity_endpoint',
    title: 'Identity & Endpoint Posture',
    shortLabel: 'User + Device',
    plane: 'edge',
    planeLabel: 'User & Device Plane',
    implementation: 'HYBRID',
    moduleRef: 'AuthGate · Endpoint Agent',
    summary:
      'Authenticates user identity via scrypt password, Google SSO, RFC 6238 TOTP, or WebAuthn passkeys and reports OS, disk encryption, AV, and patch posture (0–100).',
    inputs: ['Credentials / TOTP / WebAuthn', 'Simulated mTLS X.509 Cert', 'Device Posture Telemetry'],
    outputs: ['Verified Principal & AMR Factors', 'Device Trust Level (trusted/conditional/untrusted)'],
    productionEquivalent: 'Okta/Entra ID + CrowdStrike Falcon / Jamf MDM + hardware TPM',
    lenses: ['full', 'pep', 'secops'],
    gridCol: 1,
    gridRow: 1,
  },
  {
    id: 'perimeter_fw_dns',
    title: 'Perimeter Firewall & DNS Sinkhole',
    shortLabel: 'FW & DNS Filter',
    plane: 'data',
    planeLabel: 'Access Path',
    implementation: 'SIMULATED',
    moduleRef: 'authStore.evaluateSimulatedFirewall',
    summary:
      'Pre-proxy network inspection that blocks Tor/anonymizer exits, embargoed GeoIP regions (RU/KP), and DNS lookups to sinkholed C2, phishing, or exfiltration domains.',
    inputs: ['Source IP & GeoIP Country', 'Tor/VPN Exit Flag', 'Requested Egress Hostname'],
    outputs: ['Packet ALLOW / DROP Verdict', 'Firewall Hit Counter + Security Alert'],
    productionEquivalent: 'eBPF / nftables edge gateway + Cloudflare Gateway DNS filtering',
    lenses: ['full', 'secops'],
    gridCol: 1,
    gridRow: 2,
  },
  {
    id: 'pep_gateway',
    title: 'Policy Enforcement Point (PEP)',
    shortLabel: 'Server PEP Gate',
    plane: 'control',
    planeLabel: 'Zero Trust Core',
    implementation: 'REAL',
    moduleRef: 'server.ts · requireZeroGateSession',
    summary:
      'Default-deny server-side gatekeeper intercepting every API and application proxy call. Never trusts frontend state—validates Bearer token, idle/max TTL, and live PEP verdict.',
    inputs: ['Authorization Bearer Token', 'Target App ID & Action', 'Request IP / Context Headers'],
    outputs: ['401/403 Deny or Forward to Proxy', 'Forced Step-Up MFA Challenge'],
    productionEquivalent: 'Envoy Proxy ext_authz filter / Cloudflare Access / AWS Verified Access',
    lenses: ['full', 'pep', 'secops'],
    gridCol: 2,
    gridRow: 1,
  },
  {
    id: 'policy_engine',
    title: 'Policy Engine (Risk & RBAC)',
    shortLabel: 'Policy Engine',
    plane: 'control',
    planeLabel: 'Zero Trust Core',
    implementation: 'REAL',
    moduleRef: 'server/policyEngine.ts',
    summary:
      'Computes live risk score (0–100) from device posture deficits, GeoIP/Tor anomalies, unverified mTLS, and micro-segmented per-app RBAC rules to decide allow, require_mfa, or deny.',
    inputs: ['User Role & App Entitlements', 'Device Posture Score (0–100)', 'App Policy Thresholds & Context'],
    outputs: ['Decision: allow | require_mfa | deny', 'Explainable Risk Breakdown'],
    productionEquivalent: 'Open Policy Agent (OPA) / Cedar Policy Engine with continuous telemetry',
    lenses: ['full', 'pep'],
    gridCol: 3,
    gridRow: 1,
  },
  {
    id: 'policy_admin',
    title: 'Policy Administrator (Sessions)',
    shortLabel: 'Policy Admin',
    plane: 'control',
    planeLabel: 'Zero Trust Core',
    implementation: 'REAL',
    moduleRef: 'server/authStore.ts · tokenService.ts',
    summary:
      'Issues HMAC-signed session tokens, enforces 15-minute idle and 8-hour absolute timeouts, and executes dynamic revocation whenever risk breaches the policy deny threshold.',
    inputs: ['Policy Engine Verdict', 'MFA Challenge State', 'Admin "Revoke Now" Commands'],
    outputs: ['Active Session Issuance', 'Immediate Token & Tunnel Termination'],
    productionEquivalent: 'Short-lived OIDC/mTLS broker + distributed Redis session revocation list',
    lenses: ['full', 'pep'],
    gridCol: 2,
    gridRow: 2,
  },
  {
    id: 'ztna_proxy_sdp',
    title: 'SDP & ZTNA Application Proxy',
    shortLabel: 'SDP + App Proxy',
    plane: 'data',
    planeLabel: 'Access Path',
    implementation: 'HYBRID',
    moduleRef: 'authStore.proxyAppRequest',
    summary:
      'Software-Defined Perimeter hides unauthorized apps until entitled. Approved requests traverse an encrypted tunnel (SIMULATED) and ZTNA connector to HR, Finance, or DevOps.',
    inputs: ['PEP ALLOW Verdict', 'Active Tunnel Lease ID', 'Internal App Route & Payload'],
    outputs: ['Proxied Internal Resource Data', 'Hidden Dark-Cloud App Catalog'],
    productionEquivalent: 'WireGuard / mutual-TLS ZTNA connector (Tailscale, Zscaler Private Access)',
    lenses: ['full', 'pep', 'secops'],
    gridCol: 3,
    gridRow: 2,
  },
  {
    id: 'dlp_threat_engine',
    title: 'DLP & Threat Detection Engine',
    shortLabel: 'DLP & Threats',
    plane: 'secops',
    planeLabel: 'Security Operations',
    implementation: 'REAL',
    moduleRef: 'server/secopsEngine.ts',
    summary:
      'Inspects outbound proxy traffic & requests for SSNs, Luhn PANs, cloud keys, PEM keys, and IBANs while correlating brute-force attempts, impossible travel (<60m), and posture drift.',
    inputs: ['Outbound Proxy Payloads', 'Login Velocity & GeoIP History', 'DNS / Firewall Drops'],
    outputs: ['DLP Redacted Verdict (ALLOW/BLOCK)', 'Typed Threat Alerts & User Warnings'],
    productionEquivalent: 'Enterprise inline CASB/DLP proxy + behavioral UEBA anomaly pipeline',
    lenses: ['full', 'secops'],
    gridCol: 4,
    gridRow: 1,
  },
  {
    id: 'audit_siem',
    title: 'Audit Hash-Chain & SIEM Export',
    shortLabel: 'Audit & SIEM',
    plane: 'secops',
    planeLabel: 'Security Operations',
    implementation: 'REAL',
    moduleRef: 'authStore.buildSiemExportBundle',
    summary:
      'Appends every auth, PEP, proxy, firewall, and SecOps event into a tamper-evident SHA-256 hash chain, mirrored to Firestore and exportable via zerogate.siem.v1 JSON or SSRF-safe HTTPS webhooks.',
    inputs: ['All Control & SecOps Events', 'Firestore Security Rules', 'Public HTTPS SIEM Collector URL'],
    outputs: ['Verified SHA-256 Chain', 'SIEM JSON Bundle & Webhook Delivery'],
    productionEquivalent: 'WORM S3 / BigQuery immutable log sink + Splunk / Microsoft Sentinel HEC',
    lenses: ['full', 'pep', 'secops'],
    gridCol: 4,
    gridRow: 2,
  },
];

export const SCENARIO_TRACES: Record<
  PacketScenario,
  {
    label: string;
    subtitle: string;
    finalVerdict: 'ALLOW' | 'CHALLENGE' | 'DENY';
    steps: FlowTraceStep[];
  }
> = {
  allow: {
    label: 'Approved Employee Request',
    subtitle: 'Elena Rostova · Healthy Device (100/100) · US IP · Active Tunnel',
    finalVerdict: 'ALLOW',
    steps: [
      {
        stepNumber: 1,
        nodeId: 'identity_endpoint',
        title: 'Identity & Healthy Posture Verified',
        verdict: 'PASS',
        detail: 'Password + TOTP verified; ThinkPad X1 reports disk encrypted, AV active, patches current (100/100).',
      },
      {
        stepNumber: 2,
        nodeId: 'perimeter_fw_dns',
        title: 'Pre-Proxy Firewall & DNS Clear',
        verdict: 'PASS',
        detail: 'Source country US is permitted and target internal hostname is absent from the DNS sinkhole.',
      },
      {
        stepNumber: 3,
        nodeId: 'pep_gateway',
        title: 'Server PEP Intercepts Proxy Call',
        verdict: 'PASS',
        detail: 'Bearer session token valid, idle timeout 14:40 remaining; PEP requests live policy decision.',
      },
      {
        stepNumber: 4,
        nodeId: 'policy_engine',
        title: 'Policy Engine Scores Risk 0/100',
        verdict: 'PASS',
        detail: 'Employee role matches HR/DevOps segment and posture 100 >= min 75 -> Decision: ALLOW.',
      },
      {
        stepNumber: 5,
        nodeId: 'policy_admin',
        title: 'Policy Admin Confirms Session Lease',
        verdict: 'PASS',
        detail: 'Session remains active and refreshes activity timestamp without forced re-authentication.',
      },
      {
        stepNumber: 6,
        nodeId: 'ztna_proxy_sdp',
        title: 'SDP Reveals & Proxies App Resource',
        verdict: 'PASS',
        detail: 'Simulated AES-256-GCM tunnel forwards request via ZTNA Connector to internal HR/DevOps endpoints.',
      },
      {
        stepNumber: 7,
        nodeId: 'dlp_threat_engine',
        title: 'DLP Egress Inspection Clean',
        verdict: 'PASS',
        detail: 'Zero SSN, payment card, private key, or cloud secret patterns detected in response/payload.',
      },
      {
        stepNumber: 8,
        nodeId: 'audit_siem',
        title: 'SHA-256 Audit & SIEM Recorded',
        verdict: 'LOG',
        detail: 'PROXY_REQUEST_ALLOWED appended to hash chain and available in zerogate.siem.v1 export.',
      },
    ],
  },
  step_up: {
    label: 'Conditional Risk Step-Up',
    subtitle: 'Carlos Mendez · Unpatched Device (65/100) · Elevated Risk (45/100)',
    finalVerdict: 'CHALLENGE',
    steps: [
      {
        stepNumber: 1,
        nodeId: 'identity_endpoint',
        title: 'Endpoint Reports Patch Deficit',
        verdict: 'CHALLENGE',
        detail: 'Audit Partner Surface reports OS patches 30+ days behind -> posture drops to 65/100 (conditional).',
      },
      {
        stepNumber: 2,
        nodeId: 'pep_gateway',
        title: 'PEP Halts Unverified App Proxy',
        verdict: 'CHALLENGE',
        detail: 'PEP intercepts access request to HR Directory and triggers fresh Policy Engine check.',
      },
      {
        stepNumber: 3,
        nodeId: 'policy_engine',
        title: 'Policy Engine Requires Step-Up MFA',
        verdict: 'CHALLENGE',
        detail: 'Risk score 45 exceeds step-up threshold (35) and posture 65 < 75 -> Decision: require_mfa.',
      },
      {
        stepNumber: 4,
        nodeId: 'policy_admin',
        title: 'Policy Admin Issues Step-Up Challenge',
        verdict: 'CHALLENGE',
        detail: 'Proxy gateway pauses traffic until user satisfies additional TOTP or WebAuthn passkey prompt.',
      },
      {
        stepNumber: 5,
        nodeId: 'ztna_proxy_sdp',
        title: 'Tunnel Traffic Held Pending MFA',
        verdict: 'BLOCK',
        detail: 'Zero bytes reach the backend HR connector until step-up assurance completes.',
      },
      {
        stepNumber: 6,
        nodeId: 'dlp_threat_engine',
        title: 'User Security Warning Raised',
        verdict: 'LOG',
        detail: 'Contractor receives activity notification urging OS patch & AV remediation.',
      },
      {
        stepNumber: 7,
        nodeId: 'audit_siem',
        title: 'Step-Up Event Hash-Chained',
        verdict: 'LOG',
        detail: 'PEP_POLICY_EVALUATED (outcome: challenge) written to tamper-evident audit chain.',
      },
    ],
  },
  deny: {
    label: 'Tor + Embargoed IP + DLP Leak',
    subtitle: 'Impossible Travel (US -> RU) · Tor Exit · AWS Key in Payload',
    finalVerdict: 'DENY',
    steps: [
      {
        stepNumber: 1,
        nodeId: 'identity_endpoint',
        title: 'Compromised Context Detected',
        verdict: 'BLOCK',
        detail: 'Session shifts from 10.0.0.15 (US) to 185.220.101.99 (RU Tor exit) within <60 minutes.',
      },
      {
        stepNumber: 2,
        nodeId: 'perimeter_fw_dns',
        title: 'Perimeter Firewall Drops Tor Packet',
        verdict: 'BLOCK',
        detail: 'FW-101 matches isTorOrVpn == true ahead of the proxy and blocks egress immediately.',
      },
      {
        stepNumber: 3,
        nodeId: 'pep_gateway',
        title: 'PEP Rejects Proxy Invocation',
        verdict: 'BLOCK',
        detail: 'Server PEP rejects request (HTTP 403) and escalates risk telemetry to Policy Engine.',
      },
      {
        stepNumber: 4,
        nodeId: 'policy_engine',
        title: 'Policy Engine Computes Risk 100/100',
        verdict: 'BLOCK',
        detail: 'Untrusted posture + Tor exit + embargoed GeoIP breaches deny threshold -> Decision: DENY.',
      },
      {
        stepNumber: 5,
        nodeId: 'policy_admin',
        title: 'Dynamic Session Revocation',
        verdict: 'BLOCK',
        detail: 'Policy Administrator instantly revokes active Bearer token and terminates tunnel lease.',
      },
      {
        stepNumber: 6,
        nodeId: 'dlp_threat_engine',
        title: 'DLP & Impossible Travel Alerts Fired',
        verdict: 'BLOCK',
        detail: 'DLP blocks leaked AWS key/SSN sample and creates Critical + High SecOps alerts.',
      },
      {
        stepNumber: 7,
        nodeId: 'audit_siem',
        title: 'Audit Chain & SIEM Webhook Dispatched',
        verdict: 'LOG',
        detail: 'DYNAMIC_SESSION_REVOKED & DLP_VIOLATION_BLOCKED chained and forwarded to SIEM collector.',
      },
    ],
  },
};

export function getNodesForLens(lens: FlowLens): ArchitectureNodeSpec[] {
  if (lens === 'full') return ARCHITECTURE_NODES;
  return ARCHITECTURE_NODES.filter((n) => n.lenses.includes(lens));
}

export function getNodeScenarioVerdict(
  nodeId: ArchitectureNodeId,
  scenario: PacketScenario,
): { verdict: VerdictTag; step?: FlowTraceStep } {
  const step = SCENARIO_TRACES[scenario].steps.find((s) => s.nodeId === nodeId);
  if (!step) {
    return { verdict: 'IDLE' };
  }
  return { verdict: step.verdict, step };
}
