import { useEffect, useState } from 'react';
import type { User as FirebaseUser } from 'firebase/auth';
import { registerSessionInvalidationHandler, setMemorySessionToken } from './api/client';
import { AuthGate } from './components/AuthGate';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Phase1Workspace } from './components/Phase1Workspace';
import { signOutFirebase, syncGoogleSessionToFirestore } from './firebase';
import type { PublicUser, ZeroGateSession } from '../shared/types';

export default function App() {
  const [authState, setAuthState] = useState<{
    token: string;
    user: PublicUser;
    session: ZeroGateSession;
  } | null>(null);
  const [bannerMessage, setBannerMessage] = useState<string | null>(null);

  useEffect(() => {
    registerSessionInvalidationHandler((reason) => {
      setMemorySessionToken(null);
      setAuthState(null);
      setBannerMessage(reason);
    });
  }, []);

  async function handleAuthenticated(payload: {
    token: string;
    user: PublicUser;
    session: ZeroGateSession;
    firebaseUser?: FirebaseUser | null;
  }) {
    setBannerMessage(null);
    setAuthState({
      token: payload.token,
      user: payload.user,
      session: payload.session,
    });

    if (payload.firebaseUser) {
      await syncGoogleSessionToFirestore(payload.firebaseUser, payload.user, payload.session);
    }
  }

  async function handleSignOut(reason?: string) {
    setMemorySessionToken(null);
    setAuthState(null);
    setBannerMessage(reason || null);
    await signOutFirebase().catch(() => {});
  }

  return (
    <ErrorBoundary>
      {authState ? (
        <Phase1Workspace
          initialUser={authState.user}
          initialSession={authState.session}
          onSignOut={handleSignOut}
        />
      ) : (
        <AuthGate bannerMessage={bannerMessage} onAuthenticated={handleAuthenticated} />
      )}
    </ErrorBoundary>
  );
}
