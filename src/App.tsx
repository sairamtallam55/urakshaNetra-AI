import { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, signOut } from 'firebase/auth';
import { auth, testFirestoreConnection } from './lib/firebase';
import { checkIsAdmin, ensureUserProfile } from './lib/firestoreService';
import { pathForRoute, resolveRouteFromLocation, type AuthMode, type ViewRoute } from './lib/routing';
import { ErrorBoundary } from './components/ErrorBoundary';
import { LandingPage } from './components/LandingPage';
import { AuthViews } from './components/AuthViews';
import { WorkspaceShell } from './components/WorkspaceShell';
import { AdminDashboard } from './components/AdminDashboard';
import type { AppLanguage, ThemeMode, UserProfile } from './types';

interface ToastState {
  message: string;
  tone: 'info' | 'error' | 'success';
}

function extractReadableError(err: unknown, fallback: string): string {
  if (!(err instanceof Error)) return fallback;
  try {
    const parsed = JSON.parse(err.message);
    if (parsed && typeof parsed.error === 'string') {
      return parsed.path ? `${parsed.error} (${parsed.path})` : parsed.error;
    }
  } catch {
    // plain error message
  }
  return err.message || fallback;
}

function resolveInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem('sn_theme');
    if (saved === 'light' || saved === 'dark' || saved === 'system') return saved;
  } catch {
    // ignore storage errors
  }
  return 'system';
}

function resolveInitialLanguage(): AppLanguage {
  try {
    const saved = localStorage.getItem('sn_lang');
    if (saved === 'en' || saved === 'te' || saved === 'hi') return saved;
  } catch {
    // ignore storage errors
  }
  return 'en';
}

export default function App() {
  const initialRoute = resolveRouteFromLocation(window.location.pathname, window.location.search);
  const [view, setView] = useState<ViewRoute>(initialRoute.view);
  const [authMode, setAuthMode] = useState<AuthMode>(initialRoute.authMode);
  const [workspaceInitialTab, setWorkspaceInitialTab] = useState<'overview' | 'scan'>('overview');
  const [themeMode, setThemeMode] = useState<ThemeMode>(resolveInitialTheme);
  const [systemDark, setSystemDark] = useState<boolean>(
    () => window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false
  );
  const [language, setLanguage] = useState<AppLanguage>(resolveInitialLanguage);
  const [authReady, setAuthReady] = useState(false);
  const [userProfile, setUserProfile] = useState<UserProfile | null>(null);
  const [toast, setToast] = useState<ToastState | null>(null);

  const isDark = themeMode === 'dark' || (themeMode === 'system' && systemDark);

  const navigate = useCallback((nextView: ViewRoute, nextAuthMode?: AuthMode, replace = false) => {
    const targetAuthMode = nextAuthMode ?? (nextView === 'admin-app' ? 'admin' : 'login');
    setView(nextView);
    if (nextAuthMode !== undefined || nextView === 'admin-app') {
      setAuthMode(targetAuthMode);
    }
    const targetPath = pathForRoute(nextView, targetAuthMode);
    if (window.location.pathname !== targetPath) {
      if (replace) {
        window.history.replaceState({ view: nextView, authMode: targetAuthMode }, '', targetPath);
      } else {
        window.history.pushState({ view: nextView, authMode: targetAuthMode }, '', targetPath);
      }
    }
  }, []);

  useEffect(() => {
    const onPopState = () => {
      const next = resolveRouteFromLocation(window.location.pathname, window.location.search);
      setView(next.view);
      setAuthMode(next.authMode);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const notify = useCallback((message: string, tone: 'info' | 'error' | 'success' = 'info') => {
    setToast({ message, tone });
    setTimeout(() => {
      setToast((prev) => (prev?.message === message ? null : prev));
    }, 3600);
  }, []);

  // Sync Tailwind v4 `.dark` class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (isDark) root.classList.add('dark');
    else root.classList.remove('dark');
    try {
      localStorage.setItem('sn_theme', themeMode);
    } catch {
      // ignore
    }
  }, [isDark, themeMode]);

  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!mq) return;
    const handler = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem('sn_lang', language);
    } catch {
      // ignore
    }
  }, [language]);

  // Startup Firestore connection check + Firebase Auth Readiness Gate
  useEffect(() => {
    testFirestoreConnection().catch(() => {});
    const unsub = onAuthStateChanged(auth, async (fbUser) => {
      if (!fbUser) {
        setUserProfile(null);
        setAuthReady(true);
        return;
      }
      if (!fbUser.emailVerified) {
        setUserProfile({
          uid: fbUser.uid,
          fullName: fbUser.displayName || fbUser.email?.split('@')[0] || 'User',
          email: fbUser.email || '',
          role: 'user',
          accountStatus: 'active',
          preferredTheme: themeMode,
          preferredLanguage: language,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        });
        notify('Please verify your email address (check your inbox) to enable cloud scan history.', 'info');
        setAuthReady(true);
        return;
      }
      try {
        const profile = await ensureUserProfile({
          uid: fbUser.uid,
          email: fbUser.email || '',
          fullName: fbUser.displayName || fbUser.email?.split('@')[0] || 'User',
          emailVerified: fbUser.emailVerified,
          preferredTheme: themeMode,
          preferredLanguage: language,
        });
        if (profile.accountStatus === 'deactivated') {
          await signOut(auth);
          setUserProfile(null);
          notify('This account has been deactivated by an administrator.', 'error');
        } else {
          setUserProfile(profile);
        }
      } catch (err) {
        console.error(err);
        notify(extractReadableError(err, 'Signed in, but loading your profile from Firebase failed.'), 'error');
      } finally {
        setAuthReady(true);
      }
    });
    return () => unsub();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleToggleTheme = () => {
    setThemeMode(isDark ? 'light' : 'dark');
  };

  const handleLogout = async () => {
    try {
      await signOut(auth);
      setUserProfile(null);
      navigate('landing', 'login');
      notify('Logged out safely.', 'info');
    } catch {
      notify('Logout failed.', 'error');
    }
  };

  const handleAuthSuccess = async (isAdminFlow: boolean): Promise<string | null> => {
    const u = auth.currentUser;
    if (!u) return 'No active sign-in session found. Please try signing in again.';
    try {
      if (!u.emailVerified) {
        await u.reload();
      }
      if (!u.emailVerified) {
        return 'Your email address is not verified yet. Please verify your inbox before continuing.';
      }
      if (isAdminFlow) {
        const allowed = await checkIsAdmin(u.uid, u.email, u.emailVerified);
        if (!allowed) {
          const deniedMsg = `Access denied: ${u.email || 'This account'} does not have administrator privileges.`;
          notify(deniedMsg, 'error');
          return deniedMsg;
        }
        const profile = await ensureUserProfile({
          uid: u.uid,
          email: u.email || '',
          fullName: u.displayName || u.email?.split('@')[0] || 'Admin',
          emailVerified: u.emailVerified,
          preferredTheme: themeMode,
          preferredLanguage: language,
        });
        if (profile.accountStatus === 'deactivated') {
          await signOut(auth);
          setUserProfile(null);
          return 'This administrator account has been deactivated.';
        }
        setUserProfile({ ...profile, role: 'admin' });
        navigate('admin-app', 'admin');
        notify('Admin Console unlocked.', 'success');
        return null;
      }

      const profile = await ensureUserProfile({
        uid: u.uid,
        email: u.email || '',
        fullName: u.displayName || u.email?.split('@')[0] || 'User',
        emailVerified: u.emailVerified,
        preferredTheme: themeMode,
        preferredLanguage: language,
      });
      if (profile.accountStatus === 'deactivated') {
        await signOut(auth);
        setUserProfile(null);
        return 'This account has been deactivated by an administrator.';
      }
      setUserProfile(profile);
      setWorkspaceInitialTab('overview');
      navigate('user-app', 'login');
      return null;
    } catch (err) {
      const msg = extractReadableError(err, 'Could not complete sign-in against Firebase Firestore.');
      notify(msg, 'error');
      return msg;
    }
  };

  const renderContent = () => {
    if (!authReady && view !== 'landing') {
      return (
        <div className="min-h-screen flex items-center justify-center bg-[#F7FBFC] dark:bg-[#0B1720] text-sm text-[#586F78] dark:text-[#8FAAB3]">
          Initializing SurakshaNetra...
        </div>
      );
    }

    if (view === 'landing') {
      return (
        <LandingPage
          language={language}
          onLanguageChange={setLanguage}
          isDark={isDark}
          onToggleTheme={handleToggleTheme}
          isAuthenticated={Boolean(userProfile)}
          isAdmin={userProfile?.role === 'admin'}
          onGetStarted={() => {
            setWorkspaceInitialTab('overview');
            navigate('user-app', 'login');
          }}
          onOpenAdmin={() => navigate('admin-app', 'admin')}
          onOpenGuestScan={() => {
            setWorkspaceInitialTab('scan');
            navigate('user-app', 'login');
          }}
          onUserLogin={() => navigate('auth', 'login')}
          onRegister={() => navigate('auth', 'register')}
          onAdminLogin={() =>
            userProfile?.role === 'admin' ? navigate('admin-app', 'admin') : navigate('auth', 'admin')
          }
        />
      );
    }

    if (view === 'auth') {
      return (
        <AuthViews
          mode={authMode}
          currentUserProfile={userProfile}
          onSwitchMode={(nextMode) => navigate('auth', nextMode)}
          onBackHome={() => navigate('landing', 'login')}
          onOpenWorkspace={() => {
            setWorkspaceInitialTab('overview');
            navigate('user-app', 'login');
          }}
          onSuccess={handleAuthSuccess}
          onNotify={notify}
        />
      );
    }

    if (view === 'admin-app') {
      if (userProfile?.role === 'admin') {
        return (
          <AdminDashboard
            adminProfile={userProfile}
            isDark={isDark}
            onToggleTheme={handleToggleTheme}
            onOpenWorkspace={() => {
              setWorkspaceInitialTab('overview');
              navigate('user-app', 'login');
            }}
            onLogout={handleLogout}
            onNotify={notify}
          />
        );
      }
      return (
        <AuthViews
          mode="admin"
          currentUserProfile={userProfile}
          onSwitchMode={(nextMode) => navigate('auth', nextMode)}
          onBackHome={() => navigate('landing', 'login')}
          onOpenWorkspace={() => {
            setWorkspaceInitialTab('overview');
            navigate('user-app', 'login');
          }}
          onSuccess={handleAuthSuccess}
          onNotify={notify}
        />
      );
    }

    return (
      <WorkspaceShell
        userProfile={userProfile}
        onProfileUpdate={(patch) => setUserProfile((prev) => (prev ? { ...prev, ...patch } : prev))}
        language={language}
        onLanguageChange={setLanguage}
        themeMode={themeMode}
        onThemeModeChange={setThemeMode}
        isDark={isDark}
        onToggleTheme={handleToggleTheme}
        onLogout={handleLogout}
        onOpenAdmin={() => navigate('admin-app', 'admin')}
        onOpenAuth={(m) => navigate('auth', m)}
        onNotify={notify}
        initialTab={workspaceInitialTab}
      />
    );
  };

  return (
    <ErrorBoundary>
      {renderContent()}

      {toast && (
        <div
          role="status"
          className={`fixed bottom-5 right-5 z-50 max-w-sm px-4 py-3 rounded-xl border text-sm shadow-lg animate-sn-in ${
            toast.tone === 'error'
              ? 'bg-[#FFF5F7] dark:bg-[#3A1620] border-[#E34F64]/45 text-[#B8283E] dark:text-[#F48A9B]'
              : toast.tone === 'success'
                ? 'bg-[#ECFDF7] dark:bg-[#0E2F2A] border-[#16CFC2]/60 text-[#102A35] dark:text-[#EAF6F7]'
                : 'bg-white dark:bg-[#132630] border-[#E2ECEF] dark:border-[#25414A] text-[#172F3A] dark:text-[#EAF6F7]'
          }`}
        >
          {toast.message}
        </div>
      )}
    </ErrorBoundary>
  );
}
