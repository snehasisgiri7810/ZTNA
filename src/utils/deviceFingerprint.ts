import type { DevicePosture } from '../../shared/types';

export function detectBrowserEnvironment(): {
  name: string;
  fingerprint: string;
  posture: DevicePosture;
} {
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : 'Unknown';
  const platform = typeof navigator !== 'undefined' ? navigator.platform : 'Linux';

  let os = 'Linux';
  let osVersion = '6.x';
  if (/Mac OS X|Macintosh/i.test(ua)) {
    os = 'macOS';
    osVersion = '15.2';
  } else if (/Windows NT 10/i.test(ua)) {
    os = 'Windows';
    osVersion = '11 24H2';
  } else if (/Android/i.test(ua)) {
    os = 'Android';
    osVersion = '15';
  } else if (/iPhone|iPad/i.test(ua)) {
    os = 'iOS';
    osVersion = '18.2';
  }

  let browser = 'Chrome';
  let browserVersion = '132';
  const edgeMatch = ua.match(/Edg\/(\d+)/);
  const ffMatch = ua.match(/Firefox\/(\d+)/);
  const chromeMatch = ua.match(/Chrome\/(\d+)/);
  const safariMatch = ua.match(/Version\/(\d+).*Safari/);

  if (edgeMatch) {
    browser = 'Edge';
    browserVersion = edgeMatch[1];
  } else if (ffMatch) {
    browser = 'Firefox';
    browserVersion = ffMatch[1];
  } else if (chromeMatch) {
    browser = 'Chrome';
    browserVersion = chromeMatch[1];
  } else if (safariMatch) {
    browser = 'Safari';
    browserVersion = safariMatch[1];
  }

  const rawSig = `${os}|${platform}|${browser}|${navigator?.language || 'en'}`;
  let hash = 0;
  for (let i = 0; i < rawSig.length; i++) {
    hash = (hash * 31 + rawSig.charCodeAt(i)) >>> 0;
  }

  return {
    name: `${os} ${browser} Workstation`,
    fingerprint: `fp_web_${hash.toString(16).padStart(8, '0')}`,
    posture: {
      os,
      osVersion,
      browser,
      browserVersion,
      diskEncrypted: true,
      antivirusActive: true,
      antivirusUpdated: true,
      patchLevel: 'current',
      firewallEnabled: true,
      screenLockEnabled: true,
      managedDevice: true,
    },
  };
}
