import { useEffect, useState } from 'react';
import type { User as FirebaseUser } from 'firebase/auth';
import { ShieldCheck, KeyRound, Fingerprint, FileKey2, MailCheck, ArrowLeft, Eye, EyeOff, Network } from 'lucide-react';
import { api, setMemorySessionToken } from '../api/client';
import { signInWithGooglePopup } from '../firebase';
import { getPasskeyAssertion } from '../utils/webauthn';
import { ArchitectureDiagramModal } from './ArchitectureDiagramModal';
import type { AuthChallengeResponse, DemoAccountInfo, PublicUser, TotpSetupResponse, ZeroGateSession } from '../../shared/types';

interface AuthGateProps {
  bannerMessage: string | null;
  onAuthenticated: (payload: {
    token: string;
    user: PublicUser;
    session: ZeroGateSession;
    firebaseUser?: FirebaseUser | null;
  }) => void;
}

type AuthTab = 'signin' | 'register' | 'cert';

export function AuthGate({ bannerMessage, onAuthenticated }: AuthGateProps) {
  const [tab, setTab] = useState<AuthTab>('signin');
  const [demoAccounts, setDemoAccounts] = useState<DemoAccountInfo[]>([]);
  const [archModalOpen, setArchModalOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(bannerMessage);

  // Sign-in form
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  // Registration + email verification state
  const [regName, setRegName] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [regDepartment, setRegDepartment] = useState('Engineering');
  const [regPassword, setRegPassword] = useState('');
  const [verifyEmailAddr, setVerifyEmailAddr] = useState('');
  const [verifyTokenInput, setVerifyTokenInput] = useState('');
  const [simulatedTokenPreview, setSimulatedTokenPreview] = useState<string | null>(null);

  // MFA challenge state
  const [challenge, setChallenge] = useState<AuthChallengeResponse | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
  const [demoOtpPreview, setDemoOtpPreview] = useState<{ code: string; secondsRemaining: number } | null>(null);
  const [pendingFirebaseUser, setPendingFirebaseUser] = useState<FirebaseUser | null>(null);

  // Simulated mTLS Cert login state
  const [certEmail, setCertEmail] = useState('admin@zerogate.io');

  useEffect(() => {
    setInfo(bannerMessage);
  }, [bannerMessage]);

  useEffect(() => {
    api
      .getDemoDirectory()
      .then((res) => setDemoAccounts(res.accounts))
      .catch(() => {});
  }, []);

  function completeLogin(res: AuthChallengeResponse, fbUser: FirebaseUser | null = null) {
    if (res.status === 'authenticated' && res.token && res.user && res.session) {
      setMemorySessionToken(res.token);
      onAuthenticated({
        token: res.token,
        user: res.user,
        session: res.session,
        firebaseUser: fbUser,
      });
      return;
    }

    if (res.status === 'email_verification_required') {
      setChallenge(null);
      setTab('register');
      if (res.user?.email) setVerifyEmailAddr(res.user.email);
      if (res.verificationTokenPreview) {
        setSimulatedTokenPreview(res.verificationTokenPreview);
        setVerifyTokenInput(res.verificationTokenPreview);
      }
      setInfo(res.message);
      return;
    }

    if (res.status === 'admin_approval_pending') {
      setChallenge(null);
      setError(null);
      setInfo(res.message);
      return;
    }

    setChallenge(res);
    setTotpCode('');
    setDemoOtpPreview(null);
    setTotpSetup(null);
  }

  async function handlePasswordLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    if (!email.trim() || !password) {
      setError('Enter both email and password.');
      return;
    }
    setLoading(true);
    try {
      const res = await api.loginPassword({ email, password });
      setPendingFirebaseUser(null);
      completeLogin(res, null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setLoading(false);
    }
  }

  async function handleGoogleSso() {
    setError(null);
    setInfo(null);
    setLoading(true);
    try {
      const { user, idToken } = await signInWithGooglePopup();
      const res = await api.loginGoogleSso(idToken);
      setPendingFirebaseUser(user);
      completeLogin(res, user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Google SSO failed.');
    } finally {
      setLoading(false);
    }
  }

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setLoading(true);
    try {
      const res = await api.register({
        email: regEmail,
        displayName: regName,
        password: regPassword,
        department: regDepartment,
      });
      setVerifyEmailAddr(res.user.email);
      setSimulatedTokenPreview(res.simulatedVerificationToken);
      setVerifyTokenInput(res.simulatedVerificationToken);
      setInfo(res.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setLoading(false);
    }
  }

  async function handleVerifyEmail(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setLoading(true);
    try {
      const res = await api.verifyEmail({ email: verifyEmailAddr, token: verifyTokenInput });
      setInfo(res.message);
      setSimulatedTokenPreview(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setLoading(false);
    }
  }

  async function handleBeginTotpEnrollment() {
    if (!challenge?.challengeToken) return;
    setError(null);
    setLoading(true);
    try {
      const setup = await api.beginTotpSetup(challenge.challengeToken);
      setTotpSetup(setup);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start TOTP setup.');
    } finally {
      setLoading(false);
    }
  }

  async function handleVerifyTotp(e: React.FormEvent) {
    e.preventDefault();
    if (!challenge?.challengeToken) return;
    setError(null);
    setLoading(true);
    try {
      if (totpSetup) {
        const res = await api.activateTotpSetup({
          challengeToken: challenge.challengeToken,
          code: totpCode,
        });
        if (res.authResponse) {
          completeLogin(res.authResponse, pendingFirebaseUser);
        }
      } else {
        const res = await api.verifyTotpChallenge({
          challengeToken: challenge.challengeToken,
          code: totpCode,
        });
        completeLogin(res, pendingFirebaseUser);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid 6-digit code.');
    } finally {
      setLoading(false);
    }
  }

  async function handleFetchDemoOtp() {
    if (!challenge?.challengeToken) return;
    setError(null);
    try {
      const res = await api.getDemoTotpPreview(challenge.challengeToken);
      setDemoOtpPreview({ code: res.code, secondsRemaining: res.secondsRemaining });
      setTotpCode(res.code);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not fetch demo OTP.');
    }
  }

  async function handlePasskeySignIn(useChallenge: boolean) {
    setError(null);
    setLoading(true);
    try {
      const opts = await api.getWebAuthnAuthOptions();
      const assertion = await getPasskeyAssertion({
        challenge: opts.challenge,
        allowCredentials: opts.allowCredentials,
      });

      if ('error' in assertion) {
        setError(
          `${assertion.error} Use password + TOTP, or enroll a passkey inside your session first.`,
        );
        return;
      }

      const res = await api.verifyWebAuthnAuth({
        challengeId: opts.challengeId,
        credentialId: assertion.credentialId,
        email: email || undefined,
        challengeToken: useChallenge ? challenge?.challengeToken : undefined,
        simulated: false,
      });
      completeLogin(res, pendingFirebaseUser);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey verification failed.');
    } finally {
      setLoading(false);
    }
  }

  async function handleCertAuth(e: React.FormEvent, useChallenge = false) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.authSimulatedCert({
        email: useChallenge ? challenge?.user?.email || email : certEmail,
        challengeToken: useChallenge ? challenge?.challengeToken : undefined,
      });
      completeLogin(res, pendingFirebaseUser);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Client certificate verification failed.');
    } finally {
      setLoading(false);
    }
  }

  function fillDemoCredentials(account: DemoAccountInfo) {
    setTab('signin');
    setChallenge(null);
    setError(null);
    setInfo(`Loaded ${account.role} credentials for ${account.email}.`);
    setEmail(account.email);
    setPassword(account.passwordHint);
  }

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col">
      <header className="bg-white border-b border-slate-200 px-6 lg:px-10 h-16 flex items-center justify-between gap-8">
        <span className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
          ZeroGate
        </span>
        <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600" aria-label="Architecture phases">
          <span className="text-slate-900 whitespace-nowrap shrink-0">Phase 1: Identity &amp; MFA</span>
          <span className="text-slate-900 whitespace-nowrap shrink-0">Phase 2: Device &amp; Policy</span>
          <span className="text-slate-900 whitespace-nowrap shrink-0">Phase 3: App Proxy</span>
          <span className="text-slate-900 whitespace-nowrap shrink-0">Phase 4: Threat Ops</span>
        </nav>
        <div className="shrink-0">
          <button
            type="button"
            onClick={() => {
              setTab('register');
              setChallenge(null);
              setError(null);
            }}
            className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            Request Access
          </button>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-10 grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
        {/* Left Architecture & Demo Personas Column */}
        <section className="lg:col-span-5 space-y-8">
          <div className="space-y-3">
            <p className="text-xs font-semibold tracking-wider text-teal-800 uppercase">
              Zero Trust Network Access
            </p>
            <h1 className="font-display text-3xl font-bold tracking-tight text-slate-900 text-balance leading-tight">
              Never trust, always verify every identity before network access.
            </h1>
            <p className="text-sm text-slate-600 leading-relaxed max-w-md">
              ZeroGate enforces server-side identity verification, RFC 6238 TOTP MFA, WebAuthn
              passkeys, simulated mTLS client certificates, and idle-aware Policy Administrator
              sessions.
            </p>
            <div className="pt-1">
              <button
                type="button"
                onClick={() => setArchModalOpen(true)}
                className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 transition-colors whitespace-nowrap shrink-0"
              >
                <Network className="w-3.5 h-3.5 text-teal-800" aria-hidden="true" />
                Architecture &amp; Data Flow
              </button>
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-display text-sm font-semibold text-slate-900 whitespace-nowrap">
                Seeded Demo Personas
              </h2>
              <span className="text-xs text-slate-500 whitespace-nowrap">Real scrypt + TOTP</span>
            </div>
            <div className="divide-y divide-slate-100">
              {demoAccounts.map((acc) => (
                <div key={acc.email} className="py-3 first:pt-0 last:pb-0 flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-900 truncate">{acc.displayName}</p>
                    <p className="text-xs text-slate-500 truncate">
                      <span className="font-medium text-slate-700 capitalize">{acc.role}</span>
                      {' · '}
                      <span>{acc.department}</span>
                    </p>
                    <p className="text-xs font-mono text-slate-500 truncate mt-0.5">{acc.email}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => fillDemoCredentials(acc)}
                    className="px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
                  >
                    Fill {acc.role}
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="text-xs text-slate-500 space-y-1.5 border-t border-slate-200 pt-4">
            <p className="font-medium text-slate-700">Phase 1 Safeguards Active</p>
            <p>Deny-by-default authentication · Brute-force 5-attempt lockout · SHA-256 hash-chained audit log · In-memory Bearer tokens</p>
          </div>
        </section>

        {/* Right Interactive Auth Card */}
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-6 sm:p-8 space-y-6">
          {info && (
            <div
              role="status"
              className="p-3.5 rounded-lg bg-teal-50 border border-teal-200 text-xs text-teal-900"
            >
              {info}
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-900"
            >
              {error}
            </div>
          )}

          {challenge ? (
            <div className="space-y-6">
              <div className="flex items-center justify-between gap-4 border-b border-slate-200 pb-4">
                <div>
                  <h2 className="font-display text-lg font-semibold text-slate-900">
                    Second-Factor Verification Required
                  </h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Identity: <span className="font-mono text-slate-700">{challenge.user?.email}</span>
                    {' · '}
                    Role: <span className="capitalize">{challenge.user?.role}</span>
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setChallenge(null);
                    setError(null);
                  }}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap shrink-0"
                >
                  <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                  Back
                </button>
              </div>

              {!challenge.mfaEnrolled && !totpSetup ? (
                <div className="space-y-4 p-4 bg-slate-50 border border-slate-200 rounded-lg">
                  <p className="text-sm font-medium text-slate-900">
                    TOTP MFA Enrollment Required
                  </p>
                  <p className="text-xs text-slate-600 leading-relaxed">
                    ZeroGate enforces multi-factor authentication on every approved account. Generate
                    an RFC 6238 authenticator key to complete onboarding.
                  </p>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={handleBeginTotpEnrollment}
                    className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50"
                  >
                    Generate Authenticator QR Key
                  </button>
                </div>
              ) : (
                <form onSubmit={handleVerifyTotp} className="space-y-4">
                  {totpSetup && (
                    <div className="p-4 bg-slate-50 border border-slate-200 rounded-lg flex flex-col sm:flex-row gap-4 items-center">
                      <img
                        src={totpSetup.qrDataUrl}
                        alt="TOTP Authenticator QR Code"
                        className="w-36 h-36 bg-white p-1.5 border border-slate-200 rounded-lg shrink-0"
                      />
                      <div className="space-y-2 min-w-0">
                        <p className="text-xs font-semibold text-slate-900">
                          Scan with Google Authenticator, Authy, or 1Password
                        </p>
                        <p className="text-xs text-slate-600">
                          Manual Base32 Secret:
                        </p>
                        <p className="text-xs font-mono bg-white border border-slate-200 px-2.5 py-1.5 rounded select-all break-all">
                          {totpSetup.secret}
                        </p>
                      </div>
                    </div>
                  )}

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <label htmlFor="totp-code-input" className="text-xs font-medium text-slate-700">
                        6-Digit Authenticator OTP
                      </label>
                      {challenge.isDemoAccount && !totpSetup && (
                        <button
                          type="button"
                          onClick={handleFetchDemoOtp}
                          className="text-xs font-medium text-teal-700 hover:text-teal-900 underline"
                        >
                          Fill Demo TOTP Code
                        </button>
                      )}
                    </div>
                    <input
                      id="totp-code-input"
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      placeholder="000000"
                      className="w-full px-3.5 py-2.5 text-base font-mono tracking-widest border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-teal-700 focus:border-teal-700"
                    />
                    {demoOtpPreview && (
                      <p className="text-xs text-slate-500">
                        Demo Authenticator Code: <span className="font-mono font-semibold text-slate-900">{demoOtpPreview.code}</span>
                        {' · '}
                        Expires in <span className="font-mono">{demoOtpPreview.secondsRemaining}s</span>
                      </p>
                    )}
                  </div>

                  <button
                    type="submit"
                    disabled={loading || totpCode.length !== 6}
                    className="w-full py-2.5 px-4 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors"
                  >
                    {loading ? 'Verifying...' : totpSetup ? 'Activate TOTP & Enter ZeroGate' : 'Verify OTP & Enter ZeroGate'}
                  </button>
                </form>
              )}

              <div className="border-t border-slate-200 pt-4 space-y-2.5">
                <p className="text-xs font-medium text-slate-600">Alternative Step-Up Factors</p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => handlePasskeySignIn(true)}
                    className="flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors"
                  >
                    <Fingerprint className="w-4 h-4 text-slate-600" aria-hidden="true" />
                    Step Up with Passkey
                  </button>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={(e) => handleCertAuth(e, true)}
                    className="flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors"
                  >
                    <FileKey2 className="w-4 h-4 text-slate-600" aria-hidden="true" />
                    Client Cert (SIMULATED)
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <>
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg" role="tablist" aria-label="Authentication methods">
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === 'signin'}
                  onClick={() => {
                    setTab('signin');
                    setError(null);
                  }}
                  className={`flex-1 py-2 px-3 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                    tab === 'signin' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Sign In &amp; SSO
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === 'register'}
                  onClick={() => {
                    setTab('register');
                    setError(null);
                  }}
                  className={`flex-1 py-2 px-3 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                    tab === 'register' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Register &amp; Verify
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === 'cert'}
                  onClick={() => {
                    setTab('cert');
                    setError(null);
                  }}
                  className={`flex-1 py-2 px-3 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                    tab === 'cert' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Client Cert (SIMULATED)
                </button>
              </div>

              {tab === 'signin' && (
                <div className="space-y-5">
                  <form onSubmit={handlePasswordLogin} className="space-y-4">
                    <div className="space-y-1.5">
                      <label htmlFor="login-email" className="text-xs font-medium text-slate-700">
                        Work Email
                      </label>
                      <input
                        id="login-email"
                        type="email"
                        autoComplete="username"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="name@zerogate.io"
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-teal-700 focus:border-teal-700"
                      />
                    </div>

                    <div className="space-y-1.5">
                      <label htmlFor="login-password" className="text-xs font-medium text-slate-700">
                        Password
                      </label>
                      <div className="relative">
                        <input
                          id="login-password"
                          type={showPassword ? 'text' : 'password'}
                          autoComplete="current-password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          placeholder="Enter your password"
                          className="w-full pl-3.5 pr-10 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-teal-700 focus:border-teal-700"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword((v) => !v)}
                          aria-label={showPassword ? 'Hide password' : 'Show password'}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-500 hover:text-slate-800"
                        >
                          {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                        </button>
                      </div>
                    </div>

                    <button
                      type="submit"
                      disabled={loading}
                      className="w-full py-2.5 px-4 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors flex items-center justify-center gap-2"
                    >
                      <KeyRound className="w-4 h-4" aria-hidden="true" />
                      {loading ? 'Verifying Identity...' : 'Continue to MFA Verification'}
                    </button>
                  </form>

                  <div className="relative flex items-center py-1">
                    <div className="flex-grow border-t border-slate-200" />
                    <span className="px-3 text-xs text-slate-400">or federated / biometric sign-in</span>
                    <div className="flex-grow border-t border-slate-200" />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <button
                      type="button"
                      disabled={loading}
                      onClick={handleGoogleSso}
                      className="flex items-center justify-center gap-2 py-2.5 px-4 text-xs font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-50 transition-colors"
                    >
                      <ShieldCheck className="w-4 h-4 text-teal-700" aria-hidden="true" />
                      Single Sign-On (Google)
                    </button>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => handlePasskeySignIn(false)}
                      className="flex items-center justify-center gap-2 py-2.5 px-4 text-xs font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-50 transition-colors"
                    >
                      <Fingerprint className="w-4 h-4 text-slate-700" aria-hidden="true" />
                      Sign In with Passkey
                    </button>
                  </div>
                </div>
              )}

              {tab === 'register' && (
                <div className="space-y-6">
                  <form onSubmit={handleRegister} className="space-y-3.5">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div className="space-y-1">
                        <label htmlFor="reg-name" className="text-xs font-medium text-slate-700">
                          Full Name
                        </label>
                        <input
                          id="reg-name"
                          type="text"
                          value={regName}
                          onChange={(e) => setRegName(e.target.value)}
                          placeholder="Jordan Taylor"
                          className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-teal-700"
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="reg-dept" className="text-xs font-medium text-slate-700">
                          Department
                        </label>
                        <input
                          id="reg-dept"
                          type="text"
                          value={regDepartment}
                          onChange={(e) => setRegDepartment(e.target.value)}
                          className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-teal-700"
                        />
                      </div>
                    </div>

                    <div className="space-y-1">
                      <label htmlFor="reg-email" className="text-xs font-medium text-slate-700">
                        Work Email
                      </label>
                      <input
                        id="reg-email"
                        type="email"
                        value={regEmail}
                        onChange={(e) => setRegEmail(e.target.value)}
                        placeholder="jordan@company.com"
                        className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-teal-700"
                      />
                    </div>

                    <div className="space-y-1">
                      <label htmlFor="reg-pass" className="text-xs font-medium text-slate-700">
                        Password (min 10 characters)
                      </label>
                      <input
                        id="reg-pass"
                        type="password"
                        value={regPassword}
                        onChange={(e) => setRegPassword(e.target.value)}
                        placeholder="Create a strong passphrase"
                        className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-teal-700"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={loading}
                      className="w-full py-2.5 px-4 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50"
                    >
                      Request ZeroGate Account
                    </button>
                  </form>

                  <form onSubmit={handleVerifyEmail} className="border-t border-slate-200 pt-5 space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="text-xs font-semibold text-slate-900 flex items-center gap-1.5">
                        <MailCheck className="w-4 h-4 text-teal-700" aria-hidden="true" />
                        Email Ownership Verification
                      </h3>
                      <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
                        SIMULATED
                      </span>
                    </div>
                    {simulatedTokenPreview && (
                      <p className="text-xs text-slate-600">
                        Simulated verification code dispatched:{' '}
                        <span className="font-mono font-semibold text-slate-900">{simulatedTokenPreview}</span>
                      </p>
                    )}
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label htmlFor="verify-email-addr" className="sr-only">Email to verify</label>
                        <input
                          id="verify-email-addr"
                          type="email"
                          value={verifyEmailAddr}
                          onChange={(e) => setVerifyEmailAddr(e.target.value)}
                          placeholder="Account email"
                          className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
                        />
                      </div>
                      <div>
                        <label htmlFor="verify-token" className="sr-only">Verification token</label>
                        <input
                          id="verify-token"
                          type="text"
                          value={verifyTokenInput}
                          onChange={(e) => setVerifyTokenInput(e.target.value)}
                          placeholder="zg_verify_..."
                          className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg"
                        />
                      </div>
                    </div>
                    <button
                      type="submit"
                      disabled={loading || !verifyEmailAddr || !verifyTokenInput}
                      className="px-4 py-2 text-xs font-semibold text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg disabled:opacity-50"
                    >
                      Verify Email Token
                    </button>
                  </form>
                </div>
              )}

              {tab === 'cert' && (
                <form onSubmit={(e) => handleCertAuth(e, false)} className="space-y-4">
                  <div className="flex items-center justify-between gap-2">
                    <h2 className="text-sm font-semibold text-slate-900">
                      Mutual TLS (mTLS) Client Certificate Authentication
                    </h2>
                    <span className="font-mono text-[11px] font-semibold text-amber-800 border border-amber-300 bg-amber-50 px-1.5 py-0.5 rounded">
                      SIMULATED
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">
                    In production, an edge load balancer or client gateway validates an X.509
                    device certificate over TLS handshake. Here, ZeroGate simulates presenting a
                    server-issued client certificate for the selected identity.
                  </p>
                  <div className="space-y-1.5">
                    <label htmlFor="cert-email" className="text-xs font-medium text-slate-700">
                      Certificate Subject CN (Email)
                    </label>
                    <input
                      id="cert-email"
                      type="email"
                      value={certEmail}
                      onChange={(e) => setCertEmail(e.target.value)}
                      className="w-full px-3.5 py-2.5 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-teal-700"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={loading || !certEmail.trim()}
                    className="w-full py-2.5 px-4 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50"
                  >
                    Present Simulated Client Certificate
                  </button>
                </form>
              )}
            </>
          )}
        </section>
      </main>
      {archModalOpen && (
        <ArchitectureDiagramModal
          open={archModalOpen}
          onClose={() => setArchModalOpen(false)}
        />
      )}
    </div>
  );
}
