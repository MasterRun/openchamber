import { expect, test } from 'bun:test';
import { androidProxyPlugin } from './mobileProxyAndroid';
import { createProxyTransport } from './mobileProxyTransport';
import { createManagedRuntime, type ManagedPlugin } from '../lib/managed-runtime';
import { managedRuntime } from '../lib/managed-mobile';
import { runtimeFetch } from '../lib/runtime-fetch';
import { switchRuntimeEndpoint } from '../lib/runtime-switch';
import { runtimeAssetsNeedFetch } from '../lib/runtime-asset';
import { refreshRuntimeUrlAuthToken } from '../lib/runtime-auth';

const baseUrl = 'https://app.oc.test:9443/oc';
const loginUrl = 'https://login.oc.test:8443/login';
const binding = { instanceId: 'phone', lease: 'visit' };
const instance = { id: binding.instanceId, proxy: { kind: 'tinyauth' as const, baseUrl, loginUrl } };
const version = { status: 'ok', openchamberVersion: '1.13.2', runtime: 'web', serverId: 'one' };

test('Android channel checks both sessions, reads the API, streams events and releases on switch', async () => {
  const calls: string[] = [];
  const chunks: string[] = [];
  let listener!: (event: MessageEvent<unknown>) => void;
  let returned = false;
  let authenticated = false;
  const plugin = androidProxyPlugin({
    addEventListener: (_, onMessage) => { listener = onMessage; },
    postMessage: (text) => {
      const msg = JSON.parse(text);
      const reply = <T>(result: T) => listener(new MessageEvent('message', { data: JSON.stringify({ key: msg.key, result }) }));
      calls.push(msg.phase ?? msg.op);
      expect(msg.instanceId).toBe(binding.instanceId);
      if (msg.op === 'open') {
        expect(msg.loginUrl).toBe(loginUrl);
        expect(msg.returnUrl).toBe(baseUrl);
        returned = true;
        return reply({ status: 'returned' });
      }
      if (msg.op === 'request') {
        const url = baseUrl + (msg.phase === 'health' ? '/health' : '/auth/session');
        const contentType = 'application/json';
        if (!returned) return reply({ url, status: 302, location: loginUrl });
        if (msg.phase === 'health') return reply({ url, contentType, status: 200, json: version });
        if (msg.phase === 'password') {
          expect(msg.body.password).toBe('fixture');
          authenticated = true;
          return reply({ url, contentType, status: 200, json: { authenticated } });
        }
        if (!authenticated) return reply({ url, contentType, status: 401, json: { authenticated, locked: true } });
        return reply({ url, contentType, status: 200, json: { authenticated, scope: 'client' }, runtimeReady: true, lease: binding.lease });
      }
      expect(msg.lease).toBe(binding.lease);
      if (msg.op === 'fetch') {
        expect(msg.headers.authorization).toBeUndefined();
        expect(msg.headers.cookie).toBeUndefined();
        if (msg.url === baseUrl + '/auth/session') {
          chunks.push(JSON.stringify({ authenticated: true, scope: 'client' }));
          return reply({ status: 200, headers: { 'content-type': 'application/json' }, empty: false });
        }
        if (msg.url === baseUrl + '/api/version') {
          chunks.push(JSON.stringify(version));
          return reply({ status: 200, headers: { 'content-type': 'application/json' }, empty: false });
        }
        if (msg.method === 'POST') {
          expect(atob(msg.body)).toBe('payload');
          return reply({ status: 204, headers: {}, empty: true });
        }
        if (msg.url.startsWith(baseUrl + '/api/session/ses_1/message')) {
          expect(msg.headers['x-opencode-capabilities']).toBe('experimental-media-uri');
          expect(msg.headers['x-opencode-directory']).toBe(encodeURIComponent('/repo'));
          chunks.push(JSON.stringify({ data: [] }));
          return reply({ status: 200, headers: { 'content-type': 'application/json' }, empty: false });
        }
        expect(msg.url).toBe(baseUrl + '/api/openchamber/events?surface=mobile');
        chunks.push('data: first\n\n', 'data: second\n\n');
        return reply({ status: 200, headers: { 'content-type': 'text/event-stream' }, empty: false });
      }
      if (msg.op === 'read') return reply({ chunk: btoa(chunks.shift() ?? '') });
      reply({});
    },
  });
  const login = createProxyTransport(plugin, async (target, lease, signal, current) => {
    const managed = createManagedRuntime(plugin, { instanceId: target.id, lease }, baseUrl, () => {});
    if (!await managed.verify(target.expectedServerId, signal) || !current()) return false;
    switchRuntimeEndpoint({ apiBaseUrl: baseUrl, runtimeKey: 'proxy:phone', managed });
    return true;
  });
  try {
    expect((await login.run(instance)).kind).toBe('session-locked');
    expect(managedRuntime()).toBeUndefined();
    const result = await login.run(instance, { manual: true, body: {
      password: 'fixture', issueClientToken: true, trustDevice: true, clientLabel: 'mobile', clientKind: 'mobile', dedupeKey: 'fixture',
    } });
    expect(result.kind).toBe('connected');
    expect(calls.slice(0, 9)).toEqual(['health', 'open', 'health', 'session', 'health', 'session', 'password', 'session', 'fetch']);
    expect(runtimeAssetsNeedFetch()).toBe(true);
    expect(await refreshRuntimeUrlAuthToken()).toBe('');
    const events = await runtimeFetch('/api/openchamber/events', { query: { surface: 'mobile' } });
    expect(await events.text()).toBe('data: first\n\ndata: second\n\n');
    expect((await runtimeFetch('/api/message', { method: 'POST', body: 'payload' })).status).toBe(204);
    const messages = await runtimeFetch('/api/session/ses_1/message', {
      query: { limit: 50 }, headers: { 'x-opencode-capabilities': 'experimental-media-uri', 'x-opencode-directory': encodeURIComponent('/repo') },
    });
    expect(await messages.json()).toEqual({ data: [] });
  } finally {
    switchRuntimeEndpoint({ apiBaseUrl: '' });
  }
  expect(calls.at(-1)).toBe('release');
});

test('API verification rejects non-client sessions, a login document, a changed instance and an expired lease', async () => {
  let expired = 0;
  let releases = 0;
  let requests: string[] = [];
  const client = { authenticated: true, scope: 'client' };
  const plugin: ManagedPlugin = {
    send: async (input) => {
      requests.push(input.url);
      if (input.url.endsWith('/auth/session')) return { status: 200, json: client };
      return { status: 200, headers: { 'content-type': 'text/html' } };
    },
    read: async () => ({ done: true }), stop: async () => {}, releaseRuntime: async () => { releases++; },
  };
  const managed = createManagedRuntime(plugin, binding, baseUrl, () => { expired++; });
  const signal = new AbortController().signal;
  expect(await managed.verify('one', signal)).toBe(false);
  expect(requests).toEqual([baseUrl + '/auth/session', baseUrl + '/api/version']);
  for (const session of [
    { authenticated: false, locked: true },
    { authenticated: true, scope: 'tunnel' },
    { authenticated: true, scope: 'client', locked: true },
    { authenticated: true, scope: 'client', clientAuthRequired: true },
  ]) {
    requests = [];
    plugin.send = async (input) => {
      requests.push(input.url);
      return input.url.endsWith('/auth/session') ? { status: 200, json: session } : { status: 200, json: version };
    };
    expect(await managed.verify('one', signal)).toBe(false);
    expect(requests).toEqual([baseUrl + '/auth/session']);
  }
  requests = [];
  plugin.send = async (input) => {
    requests.push(input.url);
    return { status: 200, json: input.url.endsWith('/auth/session') ? { authenticated: true, disabled: true } : version };
  };
  expect(await managed.verify('one', signal)).toBe(true);
  expect(requests).toEqual([baseUrl + '/auth/session', baseUrl + '/api/version']);
  requests = [];
  plugin.send = async (input) => {
    requests.push(input.url);
    return { status: 200, json: input.url.endsWith('/auth/session') ? client : version };
  };
  expect(await managed.verify('two', signal)).toBe(false);
  expect(requests).toEqual([baseUrl + '/auth/session', baseUrl + '/api/version']);
  expect(await managed.verify('one', signal)).toBe(true);
  plugin.send = async () => ({ expired: true });
  expect(await managed.verify('one', signal)).toBe(false);
  expect(managed.signal.aborted).toBe(true);
  expect(expired).toBe(1);
  managed.close();
  expect(releases).toBe(1);
});
