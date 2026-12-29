import test from 'node:test';
import assert from 'node:assert/strict';
import { pathForRoute, resolveRouteFromLocation } from './routing';

test('resolves auth routes cleanly including trailing slashes and uppercase', () => {
  assert.deepEqual(resolveRouteFromLocation('/login'), { view: 'auth', authMode: 'login' });
  assert.deepEqual(resolveRouteFromLocation('/LOGIN/'), { view: 'auth', authMode: 'login' });
  assert.deepEqual(resolveRouteFromLocation('/signin'), { view: 'auth', authMode: 'login' });
  assert.deepEqual(resolveRouteFromLocation('/register'), { view: 'auth', authMode: 'register' });
  assert.deepEqual(resolveRouteFromLocation('/signup/'), { view: 'auth', authMode: 'register' });
  assert.deepEqual(resolveRouteFromLocation('/forgot-password'), { view: 'auth', authMode: 'forgot' });
  assert.deepEqual(resolveRouteFromLocation('/admin/login'), { view: 'auth', authMode: 'admin' });
  assert.deepEqual(resolveRouteFromLocation('/admin/login/'), { view: 'auth', authMode: 'admin' });
});

test('resolves admin, workspace, autostart, and fallback landing routes', () => {
  assert.deepEqual(resolveRouteFromLocation('/admin'), { view: 'admin-app', authMode: 'admin' });
  assert.deepEqual(resolveRouteFromLocation('/admin/'), { view: 'admin-app', authMode: 'admin' });
  assert.deepEqual(resolveRouteFromLocation('/workspace'), { view: 'user-app', authMode: 'login' });
  assert.deepEqual(resolveRouteFromLocation('/dashboard'), { view: 'user-app', authMode: 'login' });
  assert.deepEqual(resolveRouteFromLocation('/', '?autostart=1'), { view: 'user-app', authMode: 'login' });
  assert.deepEqual(resolveRouteFromLocation('/'), { view: 'landing', authMode: 'login' });
  assert.deepEqual(resolveRouteFromLocation('/unknown-path'), { view: 'landing', authMode: 'login' });
});

test('maps every view/authMode back to a canonical URL path', () => {
  assert.equal(pathForRoute('landing', 'login'), '/');
  assert.equal(pathForRoute('user-app', 'login'), '/workspace');
  assert.equal(pathForRoute('admin-app', 'admin'), '/admin');
  assert.equal(pathForRoute('auth', 'login'), '/login');
  assert.equal(pathForRoute('auth', 'register'), '/register');
  assert.equal(pathForRoute('auth', 'forgot'), '/forgot-password');
  assert.equal(pathForRoute('auth', 'admin'), '/admin/login');
});
