import { getApp, getApps, initializeApp } from 'firebase/app';
import { getAuth, GoogleAuthProvider, signInWithPopup, signOut, type User } from 'firebase/auth';
import {
  doc,
  getDoc,
  getDocFromServer,
  getFirestore,
  serverTimestamp,
  setDoc,
  updateDoc,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';
import type { PublicUser, ZeroGateSession } from '../shared/types';

const app = getApps().length ? getApp() : initializeApp(firebaseConfig);

export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null,
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection() {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}

if (typeof window !== 'undefined') {
  testConnection();
}

export async function signInWithGooglePopup(): Promise<{ user: User; idToken: string }> {
  const cred = await signInWithPopup(auth, googleProvider);
  const idToken = await cred.user.getIdToken();
  return { user: cred.user, idToken };
}

export async function signOutFirebase(): Promise<void> {
  if (auth.currentUser) {
    await signOut(auth);
  }
}

export interface FirestoreSyncSummary {
  syncedAt: number;
  syncedDocs: number;
  mode: 'cloud' | 'skipped';
  detail: string;
}

function safeId(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128) || 'id';
}

export async function syncGoogleSessionToFirestore(
  firebaseUser: User,
  zgUser: PublicUser,
  session: ZeroGateSession,
): Promise<void> {
  const userPath = `users/${firebaseUser.uid}`;
  try {
    const userRef = doc(db, 'users', firebaseUser.uid);
    const snap = await getDoc(userRef);
    if (!snap.exists()) {
      await setDoc(userRef, {
        uid: firebaseUser.uid,
        email: (firebaseUser.email || zgUser.email).slice(0, 254),
        displayName: (firebaseUser.displayName || zgUser.displayName).slice(0, 100),
        role: zgUser.role,
        department: zgUser.department.slice(0, 80),
        approvalStatus: zgUser.approvalStatus,
        mfaEnrolled: zgUser.mfaEnrolled,
        webauthnCount: zgUser.webauthnCredentials.length,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(userRef, {
        displayName: (firebaseUser.displayName || zgUser.displayName).slice(0, 100),
        department: zgUser.department.slice(0, 80),
        mfaEnrolled: zgUser.mfaEnrolled,
        webauthnCount: zgUser.webauthnCredentials.length,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    console.warn('Firestore user profile sync skipped:', error instanceof Error ? error.message : error);
    void userPath;
  }

  try {
    const safeSessionId = safeId(session.id);
    await setDoc(doc(db, 'ztSessions', safeSessionId), {
      sessionId: safeSessionId,
      uid: firebaseUser.uid,
      authMethods: session.authMethods.slice(0, 5),
      status: session.status,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    console.warn('Firestore session mirror skipped:', error instanceof Error ? error.message : error);
  }
}

export async function syncWorkspaceToFirestore(params: {
  devices: Array<{
    id: string;
    userId: string;
    name: string;
    fingerprint: string;
    postureScore: number;
    trustLevel: 'trusted' | 'conditional' | 'untrusted';
    posture: {
      diskEncrypted: boolean;
      antivirusActive: boolean;
      patchLevel: 'current' | 'behind_30d' | 'critical_outdated';
    };
  }>;
  policies: Array<{
    id: string;
    name: string;
    targetScope: 'global' | 'hr' | 'finance' | 'devops';
    minPostureScore: number;
    stepUpRiskThreshold: number;
    denyRiskThreshold: number;
    enabled: boolean;
  }>;
  alerts?: Array<{
    id: string;
    category: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    title: string;
    status: 'open' | 'acknowledged' | 'resolved';
  }>;
  isAdmin: boolean;
  zgUserId: string;
}): Promise<FirestoreSyncSummary> {
  const currentUser = auth.currentUser;
  if (!currentUser || !currentUser.emailVerified) {
    return {
      syncedAt: Date.now(),
      syncedDocs: 0,
      mode: 'skipped',
      detail: 'Sign in with verified Google SSO to mirror telemetry to Cloud Firestore.',
    };
  }

  let syncedDocs = 0;

  // Sync user's own devices (max 5 per sync to stay quota-efficient)
  const myDevices = params.devices.filter((d) => d.userId === params.zgUserId).slice(0, 5);
  for (const d of myDevices) {
    const devId = safeId(d.id);
    const devPath = `devices/${devId}`;
    try {
      const devRef = doc(db, 'devices', devId);
      const snap = await getDoc(devRef);
      if (!snap.exists()) {
        await setDoc(devRef, {
          deviceId: devId,
          userId: currentUser.uid,
          name: d.name.slice(0, 80) || 'Endpoint',
          fingerprint: d.fingerprint.slice(0, 64) || 'fp-unknown',
          postureScore: Math.max(0, Math.min(100, Math.round(d.postureScore))),
          trustLevel: d.trustLevel,
          diskEncrypted: Boolean(d.posture.diskEncrypted),
          antivirusActive: Boolean(d.posture.antivirusActive),
          patchLevel: d.posture.patchLevel,
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      } else {
        await updateDoc(devRef, {
          name: d.name.slice(0, 80) || 'Endpoint',
          fingerprint: d.fingerprint.slice(0, 64) || 'fp-unknown',
          postureScore: Math.max(0, Math.min(100, Math.round(d.postureScore))),
          trustLevel: d.trustLevel,
          diskEncrypted: Boolean(d.posture.diskEncrypted),
          antivirusActive: Boolean(d.posture.antivirusActive),
          patchLevel: d.posture.patchLevel,
          updatedAt: serverTimestamp(),
        });
      }
      syncedDocs += 1;
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, devPath);
    }
  }

  if (params.isAdmin) {
    for (const p of params.policies.slice(0, 5)) {
      const polId = safeId(p.id);
      const polPath = `ztPolicies/${polId}`;
      try {
        await setDoc(doc(db, 'ztPolicies', polId), {
          policyId: polId,
          name: p.name.slice(0, 80),
          targetScope: p.targetScope,
          minPostureScore: Math.max(0, Math.min(100, Math.round(p.minPostureScore))),
          stepUpRiskThreshold: Math.max(5, Math.min(95, Math.round(p.stepUpRiskThreshold))),
          denyRiskThreshold: Math.max(10, Math.min(100, Math.round(p.denyRiskThreshold))),
          enabled: Boolean(p.enabled),
          updatedAt: serverTimestamp(),
        });
        syncedDocs += 1;
      } catch (error) {
        handleFirestoreError(error, OperationType.WRITE, polPath);
      }
    }

    for (const a of (params.alerts || []).slice(0, 5)) {
      const alertId = safeId(a.id);
      const alertPath = `threatAlerts/${alertId}`;
      try {
        const alertRef = doc(db, 'threatAlerts', alertId);
        const snap = await getDoc(alertRef);
        if (!snap.exists() && a.status === 'open') {
          await setDoc(alertRef, {
            alertId,
            category: a.category,
            severity: a.severity,
            title: a.title.slice(0, 140),
            status: 'open',
            detectedAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          });
          syncedDocs += 1;
        } else if (snap.exists() && snap.data().status !== a.status) {
          await updateDoc(alertRef, {
            status: a.status,
            updatedAt: serverTimestamp(),
          });
          syncedDocs += 1;
        }
      } catch (error) {
        handleFirestoreError(error, OperationType.WRITE, alertPath);
      }
    }
  }

  return {
    syncedAt: Date.now(),
    syncedDocs,
    mode: 'cloud',
    detail: `Mirrored ${syncedDocs} record(s) to Cloud Firestore.`,
  };
}

