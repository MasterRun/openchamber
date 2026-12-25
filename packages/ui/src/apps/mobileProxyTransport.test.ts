import { expect, test } from 'bun:test';

import { createProxyTransport, parseProxyPolicy, proxyPolicy, type ProxyLoginPlugin } from './mobileProxyTransport';

const baseUrl = 'https://app.example/oc';
const loginUrl = 'https://id.example/login';
const instance = { id: 'one', proxy: { kind: 'tinyauth' as const, baseUrl, loginUrl } };
const health = `${baseUrl}/health`;
const session = `${baseUrl}/auth/session`;
const json = (url: string, status: number, payload: object) => ({ url, status, contentType: 'application/json', json: payload });
const live = json(health, 200, { status: 'ok', runtime: 'bun', openchamberVersion: '1.0', serverId: 'a' });
const locked = json(session, 401, { authenticated: false, locked: true });
const ready = json(session, 200, { authenticated: true, scope: 'client' });
const redirect = { url: health, status: 302, location: loginUrl };
const body = { password: 'synthetic', clientLabel: 'Test', trustDevice: true, issueClientToken: true, clientKind: 'mobile', dedupeKey: 'test' } as const;
type Response = Awaited<ReturnType<ProxyLoginPlugin['request']>>;

const fixture = (...responses: Response[]) => {
  const calls: string[] = [];
  const plugin: ProxyLoginPlugin = {
    request: async (input) => {
      calls.push(input.phase);
      expect(input.baseUrl).toBe(baseUrl);
      expect(input.loginUrl).toBe(loginUrl);
      expect('body' in input).toBe(input.phase === 'password');
      const response = responses.shift();
      if (!response) throw new Error('timeout');
      return response;
    },
    open: async (input) => {
      expect(input).toEqual({ instanceId: 'one', loginUrl, returnUrl: baseUrl });
      calls.push('open');
      return { status: 'returned' };
    },
    cancel: async ({ instanceId }) => { calls.push(`cancel:${instanceId}`); },
    clear: async ({ instanceId }) => { calls.push(`clear:${instanceId}`); },
  };
  return { calls, plugin };
};

test('policy persistence strips unknown fields and rejects inferred or ambiguous trust boundaries', async () => {
  expect(proxyPolicy('https://APP.example:443/oc/', loginUrl)).toEqual(instance.proxy);
  expect(parseProxyPolicy({ ...instance.proxy, extra: 'ignored' }, baseUrl)).toEqual(instance.proxy);
  expect(parseProxyPolicy(instance.proxy, 'https://other.example')).toBeNull();
  const { calls, plugin } = fixture();
  const transport = createProxyTransport(plugin);
  for (const url of ['http://id.example/login', 'ftp://id.example/login', '//id.example/login', `${loginUrl}?next=x`,
    `${loginUrl}#a`, 'https://name@id.example/login', 'https://id.example/../login', 'id.example:8443/totp',
    'id.example:8443/continue', health, session]) {
    expect(proxyPolicy(baseUrl, url)).toBeNull();
    await transport.run({ id: 'one', proxy: { ...instance.proxy, loginUrl: url } }, { manual: true, openLogin: true });
  }
  expect(calls).toEqual([]);
});

test('proxy policy accepts bare IP or host addresses and fills HTTPS plus /login', () => {
  expect(proxyPolicy('app.example:9443/oc/', 'login.example:8443')).toEqual({
    kind: 'tinyauth',
    baseUrl: 'https://app.example:9443/oc',
    loginUrl: 'https://login.example:8443/login',
  });
  expect(proxyPolicy('192.168.1.20:8443', '192.168.1.21:8443')).toEqual({
    kind: 'tinyauth',
    baseUrl: 'https://192.168.1.20:8443',
    loginUrl: 'https://192.168.1.21:8443/login',
  });
  expect(proxyPolicy('https://app.example', 'https://login.example/')).toEqual({
    kind: 'tinyauth',
    baseUrl: 'https://app.example',
    loginUrl: 'https://login.example/login',
  });
  expect(proxyPolicy('app.example:9443', 'login.example:8443/custom')).toEqual({
    kind: 'tinyauth',
    baseUrl: 'https://app.example:9443',
    loginUrl: 'https://login.example:8443/custom',
  });
});

test('concurrent resume shares one login and rechecks identity and session; no unmanaged runtime activation', async () => {
  for (const runtimeReady of [undefined, false, true]) {
    const { calls, plugin } = fixture(redirect, live, { ...ready, runtimeReady });
    const transport = createProxyTransport(plugin);
    const pending = transport.run(instance);
    expect(transport.run(instance)).toBe(pending);
    expect(await pending).toEqual({ kind: 'runtime-unavailable', serverId: 'a', detail: 'http-200' });
    expect(calls).toEqual(['health', 'open', 'health', 'session']);
  }
});

test('activation requires both a managed adapter and strict native readiness on session', async () => {
  const { plugin } = fixture(live, { ...ready, runtimeReady: false }, live, { ...ready, runtimeReady: true, lease: 'visit' });
  let activations = 0;
  const transport = createProxyTransport(plugin, () => { activations++; return true; });
  expect((await transport.run(instance)).kind).toBe('runtime-unavailable');
  expect(activations).toBe(0);
  expect((await transport.run(instance)).kind).toBe('connected');
  expect(activations).toBe(1);
});

test('unknown 401 needs explicit sign-in, repeated redirects cannot loop', async () => {
  const { calls, plugin } = fixture({ url: health, status: 401 }, redirect);
  const transport = createProxyTransport(plugin);
  expect((await transport.run(instance)).kind).toBe('manual');
  expect(calls).toEqual(['health']);
  expect((await transport.run(instance, { manual: true, openLogin: true })).kind).toBe('manual');
  expect(calls).toEqual(['health', 'open', 'health']);
});

test('credential submission revalidates identity and lock; no writes on mismatched, unknown or tunnel responses', async () => {
  for (const answer of [json(session, 401, { ...locked.json, tunnelLocked: true }), { url: session, status: 401 }, ready]) {
    const { calls, plugin } = fixture(live, answer);
    const transport = createProxyTransport(plugin);
    await transport.run(instance, { manual: true, body });
    expect(calls).toEqual(['health', 'session']);
  }
  const { calls, plugin } = fixture(redirect, live);
  const result = await createProxyTransport(plugin).run({ ...instance, expectedServerId: 'b' }, { manual: true, body });
  expect(result.kind).toBe('identity-mismatch');
  expect(calls).toEqual(['health', 'open', 'health']);
});

test('password has no fallback or replay, including after proxy expiry and ambiguous timeout', async () => {
  const { calls, plugin } = fixture(live, locked, { ...redirect, url: session }, live, locked, live, locked);
  const transport = createProxyTransport(plugin);
  expect((await transport.run(instance, { manual: true, body })).kind).toBe('session-locked');
  expect(calls).toEqual(['health', 'session', 'password', 'open', 'health', 'session']);
  expect((await transport.run(instance, { manual: true, body })).kind).toBe('write-unknown');
  expect(calls.slice(6)).toEqual(['health', 'session', 'password']);
});

test('successful password must be followed by a managed client session read', async () => {
  const { calls, plugin } = fixture(live, locked, json(session, 200, { authenticated: true }), ready);
  expect((await createProxyTransport(plugin).run(instance, { manual: true, body })).kind).toBe('runtime-unavailable');
  expect(calls).toEqual(['health', 'session', 'password', 'session']);
});

test('logout cancels native work, pauses only its own instance and drops late callbacks', async () => {
  const { calls, plugin } = fixture(live, ready);
  const request = plugin.request;
  let complete!: (value: Response) => void;
  plugin.request = () => new Promise((resolve) => { complete = resolve; });
  const transport = createProxyTransport(plugin);
  const pending = transport.run(instance);
  await Promise.resolve();
  await transport.clear('one');
  expect((await pending).kind).toBe('paused');
  plugin.request = request;
  complete(redirect);
  expect((await transport.run(instance)).kind).toBe('paused');
  expect((await transport.run({ ...instance, id: 'two' })).kind).toBe('runtime-unavailable');
  expect(calls).toEqual(['cancel:one', 'clear:one', 'health', 'session']);
});

test('non-pausing invalidation releases active work without pausing later attempts', async () => {
  const { plugin } = fixture(live, { ...ready, runtimeReady: true, lease: 'visit' });
  const request = plugin.request;
  let first = true;
  plugin.request = (input) => {
    if (first) {
      first = false;
      return new Promise(() => {});
    }
    return request(input);
  };
  const flow = createProxyTransport(plugin, () => true);
  const pending = flow.run(instance);
  await Promise.resolve();
  flow.invalidate('one');
  expect((await pending).kind).toBe('stale');
  expect((await flow.run(instance)).kind).toBe('connected');
});
