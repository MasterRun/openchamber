import { describe, expect, test } from 'bun:test';

import { classifyProxyResponse, createProxyAuthCoordinator, requestProxyOnceWithFallback, type ProxyPhase } from './mobileProxyAuth';

const target = { baseUrl: 'https://app.example/oc', loginUrl: 'https://id.example/sign-in' };
const health = `${target.baseUrl}/health`;
const session = `${target.baseUrl}/auth/session`;
const live = { status: 'ok', runtime: 'bun', openchamberVersion: '1.0' };
const json = (phase: ProxyPhase, status: number, body: unknown, expectedServerId?: string) =>
  classifyProxyResponse({ ...target, expectedServerId }, phase, {
    url: phase === 'health' ? health : session, status, json: body, contentType: 'application/json; charset=utf-8',
  });

describe('proxy boundary', () => {
  test('recognizes only the configured HTTPS page or a redirect to it from the probed endpoint', () => {
    const redirect = { url: health, status: 302, location: `${target.loginUrl}?next=/oc` };
    const page = { url: target.loginUrl, status: 200, contentType: 'text/html; charset=UTF-8' };
    expect(classifyProxyResponse(target, 'health', redirect).kind).toBe('proxy-login');
    expect(classifyProxyResponse(target, 'session', page).kind).toBe('proxy-login');
    expect(classifyProxyResponse({ ...target, loginUrl: 'https://app.example/login' }, 'health',
      { ...redirect, location: '/login' }).kind).toBe('proxy-login');
    for (const url of ['http://id.example/sign-in', 'https://id.example.invalid/sign-in', 'https://id.example:444/sign-in',
      'https://name@id.example/sign-in', `${target.loginUrl}/more`, `${target.loginUrl}%2F`, health, 'not a url']) {
      expect(classifyProxyResponse(target, 'health', { ...redirect, location: url }).kind).toBe('manual');
      expect(classifyProxyResponse(target, 'health', { ...page, url }).kind).toBe('manual');
    }
    expect(classifyProxyResponse(target, 'session', redirect).kind).toBe('manual');
    expect(classifyProxyResponse(target, 'health', { ...page, status: 500 }).kind).toBe('manual');
    expect(classifyProxyResponse(target, 'health', { ...redirect, status: 401 }).kind).toBe('proxy-login');
    expect(classifyProxyResponse(target, 'health', { ...redirect, status: 403 }).kind).toBe('proxy-login');
  });

  test('requires OpenChamber liveness and preserves an existing identity binding', () => {
    expect(json('health', 200, live)).toEqual({ kind: 'health-ok' });
    expect(json('health', 200, { ...live, serverId: 'one' }, 'one')).toEqual({ kind: 'health-ok', serverId: 'one' });
    for (const body of [live, { ...live, serverId: 'two' }]) {
      expect(json('health', 200, body, 'one').kind).toBe('identity-mismatch');
    }
    for (const body of [null, [], '<html>', { status: 'ok' }, { ...live, serverId: 1 }, { ...live, status: 'down' }]) {
      expect(json('health', 200, body).kind).toBe('manual');
    }
    expect(classifyProxyResponse(target, 'health', { url: health, status: 200, contentType: 'text/html', json: live }).kind).toBe('manual');
  });

  test('keeps unknown 401, official locks and password rejection separate', () => {
    const lock = { authenticated: false, locked: true };
    for (const phase of ['health', 'session', 'password'] as const) {
      expect(json(phase, 401, null).kind).toBe('manual');
    }
    expect(json('health', 401, lock).kind).toBe('manual');
    expect(json('session', 401, lock).kind).toBe('session-locked');
    expect(json('session', 401, { ...lock, clientAuthRequired: true }).kind).toBe('client-required');
    expect(json('session', 401, { ...lock, tunnelLocked: true }).kind).toBe('tunnel-locked');
    expect(json('password', 401, { error: 'Invalid credentials' }).kind).toBe('wrong-password');
    expect(json('session', 401, { error: 'Invalid credentials' }).kind).toBe('manual');
    expect(json('password', 429, { retryAfter: 30, locked: true })).toEqual({ kind: 'rate-limited', retryAfterSeconds: 30 });
    expect(json('password', 503, {}).kind).toBe('unavailable');
  });

  test('password success and a web-only session cannot establish mobile client access', () => {
    const ok = { authenticated: true };
    expect(json('password', 200, ok).kind).toBe('verify-session');
    expect(json('session', 200, ok).kind).toBe('client-required');
    expect(json('session', 200, { ...ok, scope: 'tunnel' }).kind).toBe('manual');
    expect(json('session', 200, { ...ok, scope: 'client', locked: true }).kind).toBe('manual');
    expect(json('session', 200, { ...ok, scope: 'client' }).kind).toBe('ready');
    expect(json('session', 200, { ...ok, disabled: true }).kind).toBe('ready');
  });
});

describe('proxy login generation', () => {
  test('shares a single window, then permits only a fresh probe, without a login loop', async () => {
    const generation = createProxyAuthCoordinator().begin('a');
    let calls = 0;
    const open = async () => { calls++; return { status: 'returned' as const }; };
    const first = generation.authenticate(open);
    expect(generation.authenticate(open)).toBe(first);
    expect(await first).toBe('recheck-health');
    expect(await generation.authenticate(open)).toBe('manual');
    expect(calls).toBe(1);
  });

  test('blocked navigation and page failure do not pause the next attempt', async () => {
    for (const status of ['blocked', 'failed'] as const) {
      const coordinator = createProxyAuthCoordinator();
      expect(await coordinator.begin('a').authenticate(async () => ({ status }))).toBe(status);
      expect(await coordinator.begin('a').authenticate(async () => ({ status: 'returned' }))).toBe('recheck-health');
    }
  });

  test('cancelling pauses only that instance across automatic selection until manual resumption', async () => {
    const coordinator = createProxyAuthCoordinator();
    const a = coordinator.begin('a');
    expect(await a.authenticate(async () => ({ status: 'cancelled' }))).toBe('paused');
    expect(a.isCurrent()).toBe(false);
    expect(coordinator.begin('b').isCurrent()).toBe(true);
    expect(await coordinator.begin('a').authenticate(async () => ({ status: 'returned' }))).toBe('paused');
    expect(coordinator.begin('a', { manual: true }).isCurrent()).toBe(true);
  });

  test('switching away and back drops late native callbacks and releases pending callers', async () => {
    const coordinator = createProxyAuthCoordinator();
    const old = coordinator.begin('a');
    let complete!: () => void;
    const pending = old.authenticate(() => new Promise((resolve) => { complete = () => resolve({ status: 'cancelled' }); }));
    await Promise.resolve();
    coordinator.begin('b');
    const fresh = coordinator.begin('a');
    expect(await pending).toBe('stale');
    complete();
    await Promise.resolve();
    old.cancel();
    expect(fresh.isCurrent()).toBe(true);
    const another = fresh.authenticate(() => new Promise(() => {}));
    fresh.cancel();
    expect(await another).toBe('paused');
  });
});

test('only unresolved current reads may fall back once; a timeout cannot duplicate a write', async () => {
  let calls = 0;
  const fallback = async () => { calls++; return 200; };
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'unknown']) {
    expect(await requestProxyOnceWithFallback(method, async () => null, fallback, () => true)).toBeNull();
    expect(await requestProxyOnceWithFallback(method, async () => { throw new Error('timeout'); }, fallback, () => true)).toBeNull();
  }
  expect(await requestProxyOnceWithFallback('GET', async () => 401, fallback, () => true)).toBe(401);
  let current = true;
  expect(await requestProxyOnceWithFallback('GET', async () => { current = false; return null; }, fallback, () => current)).toBeNull();
  expect(calls).toBe(0);
  for (const method of ['GET', 'HEAD']) {
    expect(await requestProxyOnceWithFallback(method, async () => null, fallback, () => true)).toBe(200);
  }
  expect(calls).toBe(2);
});
