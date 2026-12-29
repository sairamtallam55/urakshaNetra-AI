export type ViewRoute = 'landing' | 'auth' | 'user-app' | 'admin-app';
export type AuthMode = 'login' | 'register' | 'forgot' | 'admin';

export interface RouteState {
  view: ViewRoute;
  authMode: AuthMode;
}

function normalizePath(pathname: string): string {
  const trimmed = (pathname || '/').trim().toLowerCase();
  if (trimmed.length > 1 && trimmed.endsWith('/')) {
    return trimmed.slice(0, -1);
  }
  return trimmed || '/';
}

export function resolveRouteFromLocation(pathname: string, search = ''): RouteState {
  const params = new URLSearchParams(search);
  if (params.get('autostart') === '1') {
    return { view: 'user-app', authMode: 'login' };
  }

  const normalized = normalizePath(pathname);
  switch (normalized) {
    case '/login':
    case '/signin':
    case '/user/login':
      return { view: 'auth', authMode: 'login' };
    case '/register':
    case '/signup':
    case '/user/register':
      return { view: 'auth', authMode: 'register' };
    case '/forgot':
    case '/forgot-password':
    case '/reset-password':
      return { view: 'auth', authMode: 'forgot' };
    case '/admin/login':
    case '/admin/signin':
      return { view: 'auth', authMode: 'admin' };
    case '/admin':
    case '/admin/dashboard':
      return { view: 'admin-app', authMode: 'admin' };
    case '/workspace':
    case '/app':
    case '/dashboard':
      return { view: 'user-app', authMode: 'login' };
    default:
      return { view: 'landing', authMode: 'login' };
  }
}

export function pathForRoute(view: ViewRoute, authMode: AuthMode): string {
  if (view === 'landing') return '/';
  if (view === 'user-app') return '/workspace';
  if (view === 'admin-app') return '/admin';
  switch (authMode) {
    case 'register':
      return '/register';
    case 'forgot':
      return '/forgot-password';
    case 'admin':
      return '/admin/login';
    case 'login':
    default:
      return '/login';
  }
}
