import React, { useEffect, useMemo, useState } from 'react';
import {
  createUserWithEmailAndPassword,
  sendEmailVerification,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile,
} from 'firebase/auth';
import {
  ArrowLeft,
  Check,
  ExternalLink,
  Eye,
  EyeOff,
  Lock,
  LogOut,
  ShieldCheck,
} from 'lucide-react';
import { auth, FIREBASE_CONFIG_META, googleProvider } from '../lib/firebase';
import { evaluatePasswordStrength } from '../lib/securityUi';
import type { UserProfile } from '../types';
import { BrandMark } from './BrandMark';

interface AuthViewProps {
  mode: 'login' | 'register' | 'forgot' | 'admin';
  currentUserProfile?: UserProfile | null;
  onSwitchMode: (mode: 'login' | 'register' | 'forgot' | 'admin') => void;
  onBackHome: () => void;
  onSuccess: (isAdminFlow: boolean) => Promise<string | null>;
  onOpenWorkspace?: () => void;
  onNotify: (msg: string, tone?: 'info' | 'error' | 'success') => void;
}

const AUTH_PANEL_IMAGE = '/src/assets/images/auth_cyber_panel_1798532171016.jpg';

function formatReadableError(err: unknown, fallback: string): string {
  if (!(err instanceof Error)) return fallback;
  try {
    const parsed = JSON.parse(err.message);
    if (parsed && typeof parsed.error === 'string') {
      return parsed.path ? `${parsed.error} (${parsed.path})` : parsed.error;
    }
  } catch {
    // not JSON
  }
  return err.message || fallback;
}

export function AuthViews({
  mode,
  currentUserProfile,
  onSwitchMode,
  onBackHome,
  onSuccess,
  onOpenWorkspace,
  onNotify,
}: AuthViewProps) {
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [acceptedTerms, setAcceptedTerms] = useState(false);
  const [showPwd, setShowPwd] = useState(false);
  const [showConfirmPwd, setShowConfirmPwd] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);
  const [providerDisabled, setProviderDisabled] = useState(false);
  const [domainUnauthorized, setDomainUnauthorized] = useState(false);
  const [canResendVerification, setCanResendVerification] = useState(false);

  const isAdmin = mode === 'admin';
  const firebaseProvidersUrl = `https://console.firebase.google.com/project/${FIREBASE_CONFIG_META.projectId}/authentication/providers`;
  const firebaseSettingsUrl = `https://console.firebase.google.com/project/${FIREBASE_CONFIG_META.projectId}/authentication/settings`;
  const currentHost = typeof window !== 'undefined' ? window.location.hostname : '';
  const activeFbUser = auth.currentUser;
  const activeEmail = currentUserProfile?.email || activeFbUser?.email || '';

  const pwdEval = useMemo(() => evaluatePasswordStrength(password), [password]);
  const passwordsMatch = confirmPassword.length > 0 && password === confirmPassword;

  useEffect(() => {
    setErrorMsg(null);
    setInfoMsg(null);
    setProviderDisabled(false);
    setDomainUnauthorized(false);
    setCanResendVerification(false);
  }, [mode]);

  const finishAuth = async (adminFlow: boolean) => {
    const errText = await onSuccess(adminFlow);
    if (errText) {
      setErrorMsg(errText);
      setInfoMsg(null);
    }
  };

  const handleContinueCurrentSession = async () => {
    const user = auth.currentUser;
    if (!user) return;
    setErrorMsg(null);
    setInfoMsg(null);
    setBusy(true);
    try {
      await user.reload();
      if (!user.emailVerified) {
        setCanResendVerification(true);
        setInfoMsg('Your email address is not verified yet. Click the link in your inbox, then try again.');
        return;
      }
      await user.getIdToken(true);
      await finishAuth(isAdmin);
    } catch (err) {
      setErrorMsg(formatReadableError(err, 'Could not verify your current session.'));
    } finally {
      setBusy(false);
    }
  };

  const handleSwitchAccount = async () => {
    setBusy(true);
    setErrorMsg(null);
    setInfoMsg(null);
    try {
      await signOut(auth);
      onNotify('Signed out. You can now sign in with another account.', 'info');
    } catch (err) {
      setErrorMsg(formatReadableError(err, 'Could not sign out.'));
    } finally {
      setBusy(false);
    }
  };

  const handleResendVerification = async () => {
    const user = auth.currentUser;
    if (!user) return;
    setBusy(true);
    try {
      await sendEmailVerification(user);
      setInfoMsg(
        'Verification email sent. Check your inbox (and spam folder), click the link, then click "I\'ve verified — Continue".'
      );
      setErrorMsg(null);
    } catch (err: any) {
      if (err?.code === 'auth/too-many-requests') {
        setErrorMsg('Too many verification emails requested. Please wait a couple of minutes before trying again.');
      } else {
        setErrorMsg(err?.message || 'Could not resend verification email. Please wait a minute and try again.');
      }
    } finally {
      setBusy(false);
    }
  };

  const handleCheckVerified = async () => {
    const user = auth.currentUser;
    if (!user) {
      setErrorMsg('Please sign in again to check verification status.');
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      await user.reload();
      if (!user.emailVerified) {
        setInfoMsg('Your email is still showing as unverified. Click the verification link in your inbox and try again.');
        return;
      }
      await user.getIdToken(true);
      setCanResendVerification(false);
      onNotify('Email verified! Signing you in...', 'success');
      await finishAuth(isAdmin);
    } catch (err) {
      setErrorMsg(formatReadableError(err, 'Could not refresh verification status.'));
    } finally {
      setBusy(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setErrorMsg(null);
    setInfoMsg(null);
    setProviderDisabled(false);
    setDomainUnauthorized(false);
    setCanResendVerification(false);
    setBusy(true);
    try {
      const cred = await signInWithPopup(auth, googleProvider);
      if (cred.user) {
        await cred.user.getIdToken(true);
      }
      onNotify(isAdmin ? 'Verifying administrator access...' : 'Signed in with Google.', 'success');
      await finishAuth(isAdmin);
    } catch (err: any) {
      const code = err?.code || '';
      if (code === 'auth/popup-closed-by-user') {
        setErrorMsg('Sign-in popup was closed before completing authentication.');
      } else if (code === 'auth/cancelled-popup-request') {
        setErrorMsg('Another sign-in popup was already open. Please try clicking again.');
      } else if (code === 'auth/popup-blocked') {
        setErrorMsg(
          'Your browser blocked the Google Sign-In popup. Allow popups for this site or open the app in its own browser tab, then try again.'
        );
      } else if (code === 'auth/unauthorized-domain') {
        setDomainUnauthorized(true);
        setErrorMsg(
          `This domain (${currentHost || 'current host'}) is not authorized in Firebase Authentication. Add it under Authentication → Settings → Authorized domains.`
        );
      } else if (code === 'auth/operation-not-allowed') {
        setProviderDisabled(true);
        setErrorMsg('Google Sign-In provider is disabled in Firebase Console. Enable it under Authentication → Sign-in method.');
      } else if (code === 'auth/network-request-failed') {
        setErrorMsg('Network error reaching Firebase Authentication. Check your internet connection and try again.');
      } else if (code === 'auth/operation-not-supported-in-this-environment') {
        setErrorMsg('Google Sign-In popups are not supported in this embedded browser view. Open the app in a full browser tab to sign in.');
      } else {
        setErrorMsg(err?.message || 'Google sign-in failed. Please try again.');
      }
    } finally {
      setBusy(false);
    }
  };

  const handleEmailSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setInfoMsg(null);
    setProviderDisabled(false);
    setDomainUnauthorized(false);
    setCanResendVerification(false);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setErrorMsg('Please enter a valid email address.');
      return;
    }

    if (mode === 'forgot') {
      setBusy(true);
      try {
        await sendPasswordResetEmail(auth, trimmedEmail);
        setInfoMsg(
          'If an account with Email/Password sign-in exists for that address, a password reset link has been sent to your inbox.'
        );
      } catch (err: any) {
        if (err?.code === 'auth/operation-not-allowed') {
          setProviderDisabled(true);
          setErrorMsg(
            'Email/Password sign-in is not yet enabled in Firebase Console. Enable it under Authentication → Sign-in method, or continue with Google Sign-In.'
          );
        } else if (err?.code === 'auth/too-many-requests') {
          setErrorMsg('Too many reset requests. Please wait a few minutes and try again.');
        } else if (err?.code === 'auth/network-request-failed') {
          setErrorMsg('Network error reaching Firebase Authentication. Please try again.');
        } else {
          setInfoMsg(
            'If this email is registered with a password, a reset link will be sent. Accounts created with Google should use Google Sign-In.'
          );
        }
      } finally {
        setBusy(false);
      }
      return;
    }

    if (password.length < 8) {
      setErrorMsg('Password must be at least 8 characters long.');
      return;
    }

    if (mode === 'register') {
      if (fullName.trim().length < 2) {
        setErrorMsg('Please enter your full name.');
        return;
      }
      if (password !== confirmPassword) {
        setErrorMsg('Password and confirm password do not match.');
        return;
      }
      if (!acceptedTerms) {
        setErrorMsg('Please accept the privacy terms to continue.');
        return;
      }
    }

    setBusy(true);
    try {
      if (mode === 'register') {
        const cred = await createUserWithEmailAndPassword(auth, trimmedEmail, password);
        await updateProfile(cred.user, { displayName: fullName.trim() });
        try {
          await sendEmailVerification(cred.user);
        } catch {
          // Account created; user can request verification resend if email send hits rate limit.
        }
        setCanResendVerification(true);
        setInfoMsg(
          'Account created! We sent a verification link to your email. Click the link in your inbox, then press "I\'ve verified — Continue" below.'
        );
        onNotify('Account created. Check your inbox to verify your email.', 'success');
        return;
      } else {
        const cred = await signInWithEmailAndPassword(auth, trimmedEmail, password);
        await cred.user.reload();
        if (!cred.user.emailVerified) {
          setCanResendVerification(true);
          setInfoMsg(
            'Your email address is not verified yet. Open the link we emailed you (or click Resend verification email below), then click "I\'ve verified — Continue".'
          );
          onNotify('Please verify your email address to continue.', 'info');
          return;
        }
        await cred.user.getIdToken(true);
        onNotify(isAdmin ? 'Verifying administrator access...' : 'Signed in successfully.', 'success');
      }
      await finishAuth(isAdmin);
    } catch (err: any) {
      const code = err?.code || '';
      if (code === 'auth/operation-not-allowed') {
        setProviderDisabled(true);
        setErrorMsg(
          'Email/Password provider is disabled in Firebase Console. Use Google Sign-In right now, or enable Email/Password in Firebase Console → Authentication → Sign-in method.'
        );
      } else if (code === 'auth/unauthorized-domain') {
        setDomainUnauthorized(true);
        setErrorMsg(
          `This domain (${currentHost || 'current host'}) is not authorized in Firebase Authentication. Add it under Authentication → Settings → Authorized domains.`
        );
      } else if (code === 'auth/email-already-in-use') {
        setErrorMsg('An account with this email already exists. Please sign in instead (or use Google Sign-In if you registered with Google).');
      } else if (code === 'auth/account-exists-with-different-credential') {
        setErrorMsg('This email is already linked to Google Sign-In. Please click "Continue with Google".');
      } else if (code === 'auth/invalid-credential' || code === 'auth/wrong-password' || code === 'auth/user-not-found') {
        setErrorMsg('Invalid email or password. If you originally signed up with Google, click the Google Sign-In button above instead.');
      } else if (code === 'auth/user-disabled') {
        setErrorMsg('This account has been disabled in Firebase Authentication.');
      } else if (code === 'auth/weak-password') {
        setErrorMsg('Password is too weak. Please choose a stronger password.');
      } else if (code === 'auth/too-many-requests') {
        setErrorMsg('Too many failed attempts. Please wait a few minutes or reset your password.');
      } else if (code === 'auth/network-request-failed') {
        setErrorMsg('Network error reaching Firebase Authentication. Check your connection and try again.');
      } else {
        setErrorMsg(err?.message || 'Authentication failed.');
      }
    } finally {
      setBusy(false);
    }
  };

  const strengthColor =
    pwdEval.level === 'strong'
      ? 'bg-[#16A879]'
      : pwdEval.level === 'medium'
        ? 'bg-[#E6A23C]'
        : 'bg-[#E34F64]';

  const strengthTextColor =
    pwdEval.level === 'strong'
      ? 'text-[#16A879]'
      : pwdEval.level === 'medium'
        ? 'text-[#C2801A] dark:text-[#F0B44C]'
        : 'text-[#C83249] dark:text-[#F0687C]';

  return (
    <div className="min-h-screen grid grid-cols-1 lg:grid-cols-12 bg-[#F7FBFC] dark:bg-[#0B1720] text-[#172F3A] dark:text-[#EAF6F7]">
      {/* Left Split Visual Panel */}
      <div className="hidden lg:flex lg:col-span-5 xl:col-span-6 lg:sticky lg:top-0 lg:h-screen relative bg-[#102A35] overflow-hidden flex-col justify-between p-10 xl:p-12 text-[#EAF6F7]">
        <img
          src={AUTH_PANEL_IMAGE}
          alt="Abstract layered protective glass panels illuminated in electric aqua"
          referrerPolicy="no-referrer"
          className="absolute inset-0 w-full h-full object-cover opacity-85"
        />
        <div
          aria-hidden="true"
          className="absolute inset-0 bg-gradient-to-t from-[#0B1720]/95 via-[#102A35]/45 to-[#102A35]/70"
        />

        <div className="relative z-10 flex items-center justify-between">
          <button
            type="button"
            onClick={onBackHome}
            className="inline-flex items-center gap-2.5 cursor-pointer hover:opacity-90 transition-opacity"
          >
            <BrandMark className="w-8 h-8" />
            <span className="font-display font-bold text-xl tracking-tight">SurakshaNetra</span>
          </button>
        </div>

        <div className="relative z-10 space-y-6 max-w-md">
          <h2 className="font-display text-3xl xl:text-4xl font-bold leading-tight tracking-tight">
            {isAdmin
              ? 'Protected operations console for verified administrators.'
              : 'Investigate suspicious links before they reach your accounts.'}
          </h2>
          <p className="text-sm text-[#B8D0D8] leading-relaxed">
            Every submitted message and URL is sanitized, analyzed statically across five specialized AI agents, and
            stored securely under Firebase rule-enforced isolation.
          </p>
          <div className="space-y-3 pt-2 border-t border-white/15 text-xs text-[#D5E6EC]">
            <div className="flex items-center gap-2.5">
              <ShieldCheck className="w-4 h-4 text-[#16CFC2] shrink-0" />
              <span>Static URL inspection — zero crawling or browser redirects</span>
            </div>
            <div className="flex items-center gap-2.5">
              <Lock className="w-4 h-4 text-[#16CFC2] shrink-0" />
              <span>OTPs, PINs, card numbers, and phone numbers masked prior to storage</span>
            </div>
          </div>
        </div>
      </div>

      {/* Right Split Form Column */}
      <div className="lg:col-span-7 xl:col-span-6 flex flex-col p-5 sm:p-8">
        <div className="max-w-md w-full mx-auto flex items-center justify-between">
          <button
            type="button"
            onClick={onBackHome}
            className="inline-flex items-center gap-2 text-sm text-[#586F78] dark:text-[#8FAAB3] hover:text-[#102A35] dark:hover:text-[#16CFC2] transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Back to home</span>
          </button>
          {onOpenWorkspace && (
            <button
              type="button"
              onClick={onOpenWorkspace}
              className="text-xs font-medium text-[#586F78] dark:text-[#8FAAB3] hover:text-[#102A35] dark:hover:text-[#16CFC2] transition-colors cursor-pointer"
            >
              Guest workspace
            </button>
          )}
        </div>

        <div className="flex-1 flex items-center justify-center py-4">
          <div
            key={mode}
            className="max-w-md w-full bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 sm:p-7 space-y-4 shadow-[0_20px_48px_-28px_rgba(16,42,53,0.18)] animate-sn-in"
          >
            <div className="space-y-2">
              <div className="flex lg:hidden items-center gap-2.5 pb-1">
                <BrandMark className="w-7 h-7" />
                <span className="font-display font-bold text-lg text-[#102A35] dark:text-[#EAF6F7]">SurakshaNetra</span>
              </div>
              <h1 className="font-display text-2xl font-bold tracking-tight text-[#102A35] dark:text-[#EAF6F7]">
                {mode === 'admin'
                  ? 'Administrator Sign In'
                  : mode === 'register'
                    ? 'Create your account'
                    : mode === 'forgot'
                      ? 'Reset your password'
                      : 'Welcome back'}
              </h1>
              <p className="text-sm text-[#586F78] dark:text-[#8FAAB3]">
                {mode === 'admin'
                  ? 'Restricted access. Admin privileges are verified against Firebase Firestore security rules.'
                  : mode === 'register'
                    ? 'New accounts receive standard user access to save encrypted scan history in Firebase.'
                    : mode === 'forgot'
                      ? 'Enter your registered email address and we will send a reset link.'
                      : 'Sign in to access your scan history, Scam DNA analytics, and saved reports.'}
              </p>
            </div>

            {/* Smooth segmented switch for user login/register */}
            {(mode === 'login' || mode === 'register') && (
              <div className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-[#EFF6F8] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A]">
                <button
                  type="button"
                  onClick={() => onSwitchMode('login')}
                  className={`py-2 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                    mode === 'login'
                      ? 'bg-white dark:bg-[#132630] text-[#102A35] dark:text-[#EAF6F7] shadow-xs'
                      : 'text-[#586F78] dark:text-[#8FAAB3] hover:text-[#102A35] dark:hover:text-[#EAF6F7]'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => onSwitchMode('register')}
                  className={`py-2 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                    mode === 'register'
                      ? 'bg-white dark:bg-[#132630] text-[#102A35] dark:text-[#EAF6F7] shadow-xs'
                      : 'text-[#586F78] dark:text-[#8FAAB3] hover:text-[#102A35] dark:hover:text-[#EAF6F7]'
                  }`}
                >
                  Register
                </button>
              </div>
            )}

            {activeEmail && mode !== 'forgot' && (
              <div className="p-3.5 rounded-xl bg-[#DDF9F7]/70 dark:bg-[#16CFC2]/10 border border-[#16CFC2]/40 text-xs space-y-2.5">
                <p className="text-[#102A35] dark:text-[#EAF6F7]">
                  Signed in as <span className="font-mono font-semibold">{activeEmail}</span>
                  {currentUserProfile?.role === 'admin' ? ' · Admin' : ''}
                </p>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleContinueCurrentSession}
                    className="sn-btn-primary px-3 py-1.5 rounded-lg font-semibold cursor-pointer disabled:opacity-60"
                  >
                    {isAdmin ? 'Enter Admin Console' : 'Continue to Dashboard'}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleSwitchAccount}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-white dark:bg-[#132630] text-[#172F3A] dark:text-[#EAF6F7] hover:border-[#16CFC2] disabled:opacity-60 cursor-pointer"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    <span>Switch account</span>
                  </button>
                </div>
              </div>
            )}

            {errorMsg && (
              <div
                role="alert"
                className="p-3.5 rounded-xl bg-[#E34F64]/10 border border-[#E34F64]/35 text-sm text-[#A92439] dark:text-[#F58596] space-y-2 animate-sn-in"
              >
                <p>{errorMsg}</p>
                {providerDisabled && (
                  <a
                    href={firebaseProvidersUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 text-xs font-semibold underline hover:opacity-80"
                  >
                    <span>Open Firebase Sign-in method settings</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
                {domainUnauthorized && (
                  <a
                    href={firebaseSettingsUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 text-xs font-semibold underline hover:opacity-80"
                  >
                    <span>Open Firebase Authorized domains settings</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
              </div>
            )}

            {infoMsg && (
              <div className="p-3.5 rounded-xl bg-[#16A879]/10 border border-[#16A879]/35 text-sm text-[#0F7655] dark:text-[#4AD6A8] space-y-2 animate-sn-in">
                <p>{infoMsg}</p>
                {canResendVerification && (
                  <div className="flex flex-wrap items-center gap-3 pt-1">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={handleCheckVerified}
                      className="sn-btn-primary px-3 py-1.5 rounded-lg text-xs font-semibold disabled:opacity-60 cursor-pointer"
                    >
                      I&apos;ve verified — Continue
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={handleResendVerification}
                      className="text-xs font-semibold underline hover:opacity-80 disabled:opacity-60 cursor-pointer"
                    >
                      Resend verification email
                    </button>
                  </div>
                )}
              </div>
            )}

            {mode !== 'forgot' && (
              <button
                type="button"
                disabled={busy}
                onClick={handleGoogleSignIn}
                className="sn-btn-navy w-full py-2.5 px-4 rounded-xl text-sm font-semibold disabled:opacity-60 flex items-center justify-center gap-2 cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4" />
                <span>{isAdmin ? 'Verify Admin with Google' : 'Continue with Google'}</span>
              </button>
            )}

            {mode !== 'forgot' && (
              <div className="flex items-center gap-3 text-xs text-[#586F78] dark:text-[#8FAAB3]">
                <div className="flex-1 h-px bg-[#E2ECEF] dark:bg-[#25414A]" />
                <span>or continue with email</span>
                <div className="flex-1 h-px bg-[#E2ECEF] dark:bg-[#25414A]" />
              </div>
            )}

            <form onSubmit={handleEmailSubmit} className="space-y-3">
              {mode === 'register' && (
                <div className="space-y-1.5">
                  <label htmlFor="auth-name" className="block text-xs font-medium text-[#172F3A] dark:text-[#EAF6F7]">
                    Full name
                  </label>
                  <input
                    id="auth-name"
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    className="w-full px-3.5 py-2.5 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm text-[#172F3A] dark:text-[#EAF6F7] focus:outline-none focus:ring-2 focus:ring-[#16CFC2] focus:border-[#16CFC2] transition-shadow"
                    placeholder="Enter your full name"
                  />
                </div>
              )}

              <div className="space-y-1.5">
                <label htmlFor="auth-email" className="block text-xs font-medium text-[#172F3A] dark:text-[#EAF6F7]">
                  Email address
                </label>
                <input
                  id="auth-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm text-[#172F3A] dark:text-[#EAF6F7] focus:outline-none focus:ring-2 focus:ring-[#16CFC2] focus:border-[#16CFC2] transition-shadow"
                  placeholder="you@example.com"
                />
              </div>

              {mode !== 'forgot' && (
                <div className="space-y-2">
                  <label htmlFor="auth-password" className="block text-xs font-medium text-[#172F3A] dark:text-[#EAF6F7]">
                    Password
                  </label>
                  <div className="relative">
                    <input
                      id="auth-password"
                      type={showPwd ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full px-3.5 py-2.5 pr-10 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm text-[#172F3A] dark:text-[#EAF6F7] focus:outline-none focus:ring-2 focus:ring-[#16CFC2] focus:border-[#16CFC2] transition-shadow"
                      placeholder="Minimum 8 characters"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPwd((v) => !v)}
                      aria-label={showPwd ? 'Hide password' : 'Show password'}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-[#586F78] dark:text-[#8FAAB3] hover:text-[#102A35] dark:hover:text-[#16CFC2] cursor-pointer"
                    >
                      {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>

                  {/* Live password strength meter & validation checklist on Register */}
                  {mode === 'register' && password.length > 0 && (
                    <div className="space-y-2 pt-1 animate-sn-in">
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-[#586F78] dark:text-[#8FAAB3]">Password strength</span>
                        <span className={`font-semibold ${strengthTextColor}`}>{pwdEval.label}</span>
                      </div>
                      <div className="h-1.5 rounded-full bg-[#EFF6F8] dark:bg-[#0B1720] overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all duration-300 ${strengthColor}`}
                          style={{ width: `${pwdEval.score}%` }}
                        />
                      </div>
                      <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] pt-0.5">
                        {[
                          [pwdEval.checks.minLength, '8+ characters'],
                          [pwdEval.checks.hasUpper, 'Uppercase letter'],
                          [pwdEval.checks.hasLower, 'Lowercase letter'],
                          [pwdEval.checks.hasNumber, 'Number (0–9)'],
                          [pwdEval.checks.hasSymbol, 'Special symbol'],
                        ].map(([ok, label]) => (
                          <div
                            key={String(label)}
                            className={`flex items-center gap-1.5 ${
                              ok ? 'text-[#16A879]' : 'text-[#586F78] dark:text-[#8FAAB3]'
                            }`}
                          >
                            <Check className={`w-3 h-3 shrink-0 ${ok ? 'opacity-100' : 'opacity-30'}`} />
                            <span>{label}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {mode === 'register' && (
                <>
                  <div className="space-y-1.5">
                    <label htmlFor="auth-confirm" className="block text-xs font-medium text-[#172F3A] dark:text-[#EAF6F7]">
                      Confirm password
                    </label>
                    <div className="relative">
                      <input
                        id="auth-confirm"
                        type={showConfirmPwd ? 'text' : 'password'}
                        required
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        className="w-full px-3.5 py-2.5 pr-10 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm text-[#172F3A] dark:text-[#EAF6F7] focus:outline-none focus:ring-2 focus:ring-[#16CFC2] focus:border-[#16CFC2] transition-shadow"
                        placeholder="Re-enter password"
                      />
                      <button
                        type="button"
                        onClick={() => setShowConfirmPwd((v) => !v)}
                        aria-label={showConfirmPwd ? 'Hide confirm password' : 'Show confirm password'}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-[#586F78] dark:text-[#8FAAB3] hover:text-[#102A35] dark:hover:text-[#16CFC2] cursor-pointer"
                      >
                        {showConfirmPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                    {confirmPassword.length > 0 && (
                      <p
                        className={`text-[11px] font-medium ${
                          passwordsMatch ? 'text-[#16A879]' : 'text-[#C83249] dark:text-[#F0687C]'
                        }`}
                      >
                        {passwordsMatch ? 'Passwords match' : 'Passwords do not match yet'}
                      </p>
                    )}
                  </div>
                  <label className="flex items-start gap-2.5 text-xs text-[#586F78] dark:text-[#8FAAB3] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={acceptedTerms}
                      onChange={(e) => setAcceptedTerms(e.target.checked)}
                      className="mt-0.5 accent-[#16CFC2]"
                    />
                    <span>I agree that submitted messages are masked and analyzed strictly for cybersecurity assessment.</span>
                  </label>
                </>
              )}

              <button
                type="submit"
                disabled={busy}
                className="w-full py-2.5 px-4 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#EFF6F8] dark:bg-[#19313E] text-[#102A35] dark:text-[#EAF6F7] text-sm font-semibold hover:border-[#16CFC2] disabled:opacity-60 transition-colors cursor-pointer"
              >
                {busy
                  ? 'Please wait...'
                  : mode === 'register'
                    ? 'Create Account'
                    : mode === 'forgot'
                      ? 'Send Reset Link'
                      : isAdmin
                        ? 'Sign in to Admin Console'
                        : 'Sign in with Email'}
              </button>
            </form>

            <div className="pt-3 border-t border-[#E2ECEF] dark:border-[#25414A] flex flex-wrap items-center justify-between gap-2 text-xs text-[#586F78] dark:text-[#8FAAB3]">
              {mode === 'login' && (
                <>
                  <button
                    type="button"
                    onClick={() => onSwitchMode('forgot')}
                    className="hover:text-[#102A35] dark:hover:text-[#16CFC2] hover:underline cursor-pointer"
                  >
                    Forgot password?
                  </button>
                  <button
                    type="button"
                    onClick={() => onSwitchMode('admin')}
                    className="hover:text-[#102A35] dark:hover:text-[#16CFC2] hover:underline cursor-pointer"
                  >
                    Admin sign in
                  </button>
                </>
              )}
              {mode === 'register' && (
                <button
                  type="button"
                  onClick={() => onSwitchMode('login')}
                  className="hover:text-[#102A35] dark:hover:text-[#16CFC2] hover:underline cursor-pointer"
                >
                  Already have an account? Sign in
                </button>
              )}
              {mode === 'forgot' && (
                <button
                  type="button"
                  onClick={() => onSwitchMode('login')}
                  className="hover:text-[#102A35] dark:hover:text-[#16CFC2] hover:underline cursor-pointer"
                >
                  Back to Sign In
                </button>
              )}
              {mode === 'admin' && (
                <>
                  <button
                    type="button"
                    onClick={() => onSwitchMode('login')}
                    className="hover:text-[#102A35] dark:hover:text-[#16CFC2] hover:underline cursor-pointer"
                  >
                    Standard user login
                  </button>
                  <button
                    type="button"
                    onClick={() => onSwitchMode('forgot')}
                    className="hover:text-[#102A35] dark:hover:text-[#16CFC2] hover:underline cursor-pointer"
                  >
                    Forgot password?
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
