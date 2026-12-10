function b64UrlToUint8Array(b64url: string): Uint8Array {
  const padding = '='.repeat((4 - (b64url.length % 4)) % 4);
  const base64 = (b64url + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(base64);
  const arr = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    arr[i] = raw.charCodeAt(i);
  }
  return arr;
}

function bufferToB64Url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function isWebAuthnSupported(): boolean {
  return typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined' && Boolean(navigator.credentials);
}

export async function createPasskeyCredential(options: {
  challenge: string;
  rpName: string;
  user: { id: string; name: string; displayName: string };
}): Promise<{ credentialId: string; publicKeyB64: string; simulated: false } | { error: string }> {
  if (!isWebAuthnSupported()) {
    return { error: 'WebAuthn PublicKeyCredential is unavailable in this browser context.' };
  }

  try {
    const challengeBytes = b64UrlToUint8Array(options.challenge);
    const userIdBytes = new TextEncoder().encode(options.user.id);
    const cred = (await navigator.credentials.create({
      publicKey: {
        challenge: challengeBytes.buffer as ArrayBuffer,
        rp: {
          name: options.rpName,
          id: window.location.hostname,
        },
        user: {
          id: userIdBytes.buffer as ArrayBuffer,
          name: options.user.name,
          displayName: options.user.displayName,
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        authenticatorSelection: {
          userVerification: 'preferred',
          residentKey: 'preferred',
        },
        timeout: 45_000,
        attestation: 'none',
      },
    })) as PublicKeyCredential | null;

    if (!cred) {
      return { error: 'Passkey creation cancelled.' };
    }

    const response = cred.response as AuthenticatorAttestationResponse;
    return {
      credentialId: cred.id,
      publicKeyB64: bufferToB64Url(response.attestationObject),
      simulated: false,
    };
  } catch (err) {
    return {
      error: err instanceof Error ? err.message : 'Passkey hardware prompt blocked by browser/iframe policy.',
    };
  }
}

export async function getPasskeyAssertion(options: {
  challenge: string;
  allowCredentials: Array<{ id: string; type: 'public-key' }>;
}): Promise<{ credentialId: string; simulated: false } | { error: string }> {
  if (!isWebAuthnSupported()) {
    return { error: 'WebAuthn PublicKeyCredential is unavailable in this browser context.' };
  }

  try {
    const challengeBytes = b64UrlToUint8Array(options.challenge);
    const allowCredentials: PublicKeyCredentialDescriptor[] = options.allowCredentials
      .filter((c) => !c.id.startsWith('sim_pk_'))
      .map((c) => ({
        type: 'public-key',
        id: b64UrlToUint8Array(c.id).buffer as ArrayBuffer,
      }));

    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: challengeBytes.buffer as ArrayBuffer,
        rpId: window.location.hostname,
        allowCredentials: allowCredentials.length ? allowCredentials : undefined,
        userVerification: 'preferred',
        timeout: 45_000,
      },
    })) as PublicKeyCredential | null;

    if (!assertion) {
      return { error: 'Passkey assertion cancelled.' };
    }
    return { credentialId: assertion.id, simulated: false };
  } catch (err) {
    return {
      error: err instanceof Error ? err.message : 'Passkey biometric prompt unavailable in this iframe/browser.',
    };
  }
}
