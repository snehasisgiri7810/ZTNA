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
    // Non-blocking telemetry sync failure is logged with structured Firestore context
    console.warn('Firestore user profile sync skipped:', error instanceof Error ? error.message : error);
    void userPath;
  }

  try {
    const safeSessionId = session.id.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 128);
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
