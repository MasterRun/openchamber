import React, { act } from 'react';
import { expect, spyOn, test } from 'bun:test';
import { flushSync } from 'react-dom';
import { createRoot } from 'react-dom/client';
import { Window } from 'happy-dom';

import type { AccountMachine } from '@/lib/account/machines';
import { I18nProvider } from '@/lib/i18n';
import { getRuntimeExtraHeadersSync } from '@/lib/runtime-auth';
import { adoptRelayTunnel } from '@/lib/relay/runtime-tunnel';
import type { RelayTunnelClient } from '@/lib/relay/tunnel-client';
import { switchRuntimeEndpoint } from '@/lib/runtime-switch';
import { createManagedRuntime } from '@/lib/managed-runtime';
import { autoConnectLastInstance, findActiveConnection, findSavedConnectionByInstanceId, getAutoConnectTargetLabel, loadMobileConnectionHeaders, readConnections, reprobeActiveConnection, resumeMobileConnection, secureTokenKeyOf, upsertMobileConnection, useMobileConnection } from './mobileConnections';
import { MobileInstanceButton } from './MobileInstanceButton';
import { proxyLogin, proxyText } from './mobileProxyLogin';
import { createProxyTransport } from './mobileProxyTransport';

const installDom = () => {
  const dom = new Window({ url: 'http://localhost' });
  const originals = new Map<string, PropertyDescriptor | undefined>();
  for (const [name, value] of Object.entries({
    window: dom, document: dom.document, navigator: dom.navigator, localStorage: dom.localStorage,
    HTMLElement: dom.HTMLElement, Node: dom.Node, Event: dom.Event, CustomEvent: dom.CustomEvent,
    IS_REACT_ACT_ENVIRONMENT: true,
  })) {
    originals.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  }
  return async () => {
    await dom.happyDOM.close();
    for (const [name, descriptor] of originals) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else Reflect.deleteProperty(globalThis, name);
    }
  };
};

type RecordedRequest = { url: string; method: string; headers: Headers; redirect?: RequestRedirect };

const mountConnectionHarness = async (answer: (url: string, method: string, headers: Headers) => Response) => {
  const restoreDom = installDom();
  const requests: RecordedRequest[] = [];
  const fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = String(input);
    const headers = new Headers(init?.headers);
    const method = init?.method || 'GET';
    requests.push({ url, method, headers, redirect: init?.redirect });
    return answer(url, method, headers);
  });
  const container = document.createElement('div');
  document.body.append(container);
  const root = createRoot(container);
  let controller: ReturnType<typeof useMobileConnection> | undefined;
  const state = { connected: 0 };
  const Harness = () => {
    controller = useMobileConnection(() => { state.connected += 1; });
    return null;
  };
  await act(async () => root.render(<I18nProvider><Harness /></I18nProvider>));
  const connection = () => {
    if (!controller) throw new Error('Connection controller not mounted');
    return controller;
  };
  const unmount = async () => {
    await act(async () => root.unmount());
    switchRuntimeEndpoint({ apiBaseUrl: '', clientToken: null });
    fetchSpy.mockRestore();
    await restoreDom();
  };
  return { connection, requests, state, unmount };
};

test('the footer follows the active binding and its name even when a different connection sorts first', async () => {
  const restoreDom = installDom();
  const container = document.createElement('div');
  const root = createRoot(container);
  const url = 'https://app.example';
  const candidates = [{ kind: 'direct' as const, url }];
  const proxy = { kind: 'tinyauth' as const, baseUrl: url, loginUrl: 'https://id.example/login' };
  try {
    const [managed] = await upsertMobileConnection({ label: 'Managed', candidates, proxy });
    const [direct] = await upsertMobileConnection({ label: 'Direct', candidates });
    switchRuntimeEndpoint({ apiBaseUrl: url, runtimeKey: secureTokenKeyOf(direct) });
    await act(async () => root.render(<I18nProvider><MobileInstanceButton onClick={() => {}} /></I18nProvider>));
    expect(container.textContent).toBe('Direct');
    await act(async () => switchRuntimeEndpoint({ apiBaseUrl: url, runtimeKey: secureTokenKeyOf(managed) }));
    expect(getAutoConnectTargetLabel()).toBe('Direct');
    expect(container.textContent).toBe('Managed');
    await act(async () => switchRuntimeEndpoint({ apiBaseUrl: url, runtimeKey: secureTokenKeyOf(direct) }));
    await act(async () => { await upsertMobileConnection({ id: direct.id, label: 'Renamed', candidates }); });
    expect(container.textContent).toBe('Renamed');
    await act(async () => switchRuntimeEndpoint({ apiBaseUrl: '', clientToken: null }));
    expect(container.textContent).not.toBe('Renamed');
    expect(container.querySelector('button')).toBeTruthy();
  } finally {
    await act(async () => root.unmount());
    switchRuntimeEndpoint({ apiBaseUrl: '', clientToken: null });
    await restoreDom();
  }
});

test('only an activated proxy becomes the cold-start target, even when activation closes the picker immediately', async () => {
  const { connection, unmount } = await mountConnectionHarness(() => Response.error());
  const url = 'https://managed.example';
  const contentType = 'application/json';
  let authenticated = false;
  let closePicker = true;
  const login = createProxyTransport({
    open: async () => ({ status: 'returned' }),
    clear: async () => {},
    cancel: async () => {},
    request: async ({ phase, body }) => {
      if (phase === 'health') return {
        url: url + '/health', status: 200, contentType,
        json: { status: 'ok', runtime: 'web', openchamberVersion: '1.13.2', serverId: 'managed' },
      };
      const session = { url: url + '/auth/session', contentType };
      if (phase === 'password') {
        authenticated = body?.password === 'fixture';
        if (!authenticated) return { ...session, status: 401, json: { error: 'Invalid credentials' } };
      }
      if (!authenticated) return { ...session, status: 401, json: { authenticated, locked: true } };
      return { ...session, status: 200, json: { authenticated, scope: 'client' }, runtimeReady: true, lease: 'visit' };
    },
  }, ({ id }) => {
    switchRuntimeEndpoint({ apiBaseUrl: url, runtimeKey: 'proxy:' + id });
    if (closePicker) login.invalidate(id);
    return true;
  });
  const run = spyOn(proxyLogin, 'run').mockImplementation(login.run);
  try {
    const [direct] = await upsertMobileConnection({ label: 'Direct', candidates: [{ kind: 'direct', url: 'https://direct.example' }] });
    await act(async () => connection().connect({ url, label: 'Managed', proxyLoginUrl: 'https://id.example/login' }));
    expect(connection().pendingConnection?.serverId).toBe('managed');
    await act(async () => connection().submitPassword('wrong'));
    expect(getAutoConnectTargetLabel()).toBe('Direct');
    await act(async () => connection().submitPassword('fixture'));
    expect(findActiveConnection()?.label).toBe('Managed');
    expect(getAutoConnectTargetLabel()).toBe('Managed');
    await act(async () => { await connection().saveConnection({ id: direct.id, label: 'Renamed', url: 'https://direct.example' }); });
    switchRuntimeEndpoint({ apiBaseUrl: '', clientToken: null });
    closePicker = false;
    expect(await autoConnectLastInstance()).toEqual({ status: 'connected' });
    expect(findActiveConnection()?.label).toBe('Managed');
  } finally {
    run.mockRestore();
    await unmount();
  }
});

test('managed connection persists only policy and routes manual, password, cold resume and deletion away from direct HTTP', async () => {
  const { connection, requests, state, unmount } = await mountConnectionHarness(() => Response.error());
  const run = spyOn(proxyLogin, 'run').mockResolvedValueOnce({ kind: 'session-locked', serverId: 'managed' })
    .mockResolvedValue({ kind: 'runtime-unavailable', serverId: 'managed' });
  const clear = spyOn(proxyLogin, 'clear').mockResolvedValue(undefined);
  try {
    const url = 'https://app.example/oc';
    const loginUrl = 'https://id.example/login';
    await act(async () => connection().connect({ url, proxyLoginUrl: loginUrl }));
    const saved = readConnections()[0];
    expect(saved.proxy).toEqual({ kind: 'tinyauth', baseUrl: url, loginUrl });
    expect(saved.serverId).toBe('managed');
    expect(connection().pendingConnection?.id).toBe(saved.id);
    await act(async () => connection().submitPassword('fixture'));
    expect(run.mock.calls[1][0].expectedServerId).toBe('managed');
    expect(run.mock.calls[1][1]?.body?.issueClientToken).toBe(true);
    expect(connection().error).toBeTruthy();
    expect(JSON.stringify(readConnections())).not.toContain('fixture');
    expect((await autoConnectLastInstance()).status).toBe('proxy-blocked');
    expect(state.connected).toBe(0);
    await act(async () => { await connection().removeConnection(saved.id); });
    expect(clear.mock.calls).toEqual([[saved.id]]);
    expect(readConnections()).toEqual([]);
    expect(requests).toEqual([]);
  } finally {
    clear.mockRestore();
    run.mockRestore();
    await unmount();
  }
});

test('managed resume keeps the native failure reason for the connection notice', async () => {
  const { connection, requests, unmount } = await mountConnectionHarness(() => Response.error());
  const run = spyOn(proxyLogin, 'run').mockResolvedValue({ kind: 'runtime-unavailable', serverId: 'managed', detail: 'http-200' });
  try {
    const url = 'https://app.example/oc';
    const loginUrl = 'https://id.example/login';
    await act(async () => connection().connect({ url, proxyLoginUrl: loginUrl }));
    const saved = readConnections()[0];
    const managed = createManagedRuntime({
      send: async () => ({ status: 200, json: {} }),
      read: async () => ({ done: true }),
      stop: async () => {},
      releaseRuntime: async () => {},
    }, { instanceId: saved.id, lease: 'visit' }, url, () => {});
    switchRuntimeEndpoint({ apiBaseUrl: url, runtimeKey: `proxy:${saved.id}`, managed });
    let reprobeReason: string | undefined;
    let reprobeDetail: string | undefined;
    let resumeReason: string | undefined;
    let resumeDetail: string | undefined;
    expect(await reprobeActiveConnection({ onProxyBlocked: (reason, detail) => { reprobeReason = reason; reprobeDetail = detail; } })).toBe('proxy-blocked');
    expect(await resumeMobileConnection(false, () => true, (reason, detail) => { resumeReason = reason; resumeDetail = detail; })).toBe('proxy-blocked');
    expect(reprobeReason).toBe('runtime-unavailable');
    expect(reprobeDetail).toBe('http-200');
    expect(resumeReason).toBe('runtime-unavailable');
    expect(resumeDetail).toBe('http-200');
    const auto = await autoConnectLastInstance();
    expect(auto.status).toBe('proxy-blocked');
    if (auto.status === 'proxy-blocked') {
      expect(auto.reason).toBe('runtime-unavailable');
      expect(auto.detail).toBe('http-200');
    }
    expect(proxyText('zh-CN').result('unavailable')).toBe('连接暂时不可用，请检查网络后重试。');
    expect(requests).toEqual([]);
  } finally {
    run.mockRestore();
    await unmount();
  }
});

test('manual reconnect and password submission each verify the identity learned at first sign-in', async () => {
  let serverId = 'saved';
  let authenticated = true;
  const { connection, requests, unmount } = await mountConnectionHarness((url) =>
    Response.json(url.endsWith('/health') ? { serverId } : { authenticated }));
  try {
    const url = 'https://saved.example';
    await act(async () => connection().connect({ url, clientToken: 'fixture' }));
    const { id, pushServerId } = connection().connections[0];
    expect(pushServerId).toBe('saved');
    requests.length = 0;
    serverId = 'other';
    await act(async () => connection().connect({ id, url }));
    expect(requests.map((r) => [r.url, r.headers.has('Authorization')])).toEqual([[`${url}/health`, false]]);
    serverId = 'saved';
    authenticated = false;
    await act(async () => connection().connect({ id, url }));
    expect(connection().pendingConnection).not.toBeNull();
    requests.length = 0;
    serverId = 'other';
    await act(async () => connection().submitPassword('fixture'));
    expect(requests.map((r) => r.url)).toEqual([`${url}/health`]);
  } finally {
    await unmount();
  }
});

test('password sign-in keeps proxy headers, editing clears them, and deletion removes the connection', async () => {
  const harness = await mountConnectionHarness((url, method, headers) => {
    if (url.endsWith('/health')) return Response.json({ status: 'ok' });
    if (url.endsWith('/auth/session')) {
      if (headers.get('X-Proxy') !== 'secret') return new Response(null, { status: 403 });
      return Response.json(method === 'POST' ? { clientToken: 'issued-client-token' } : { authenticated: false });
    }
    return Response.json({});
  });
  const { connection, requests } = harness;
  try {
    await act(async () => connection().connect({ url: 'https://protected.example', requestHeaders: { 'X-Proxy': 'secret', Authorization: 'wrong-token' } }));
    expect(connection().pendingConnection).not.toBeNull();
    expect(connection().connections).toHaveLength(1);
    const id = connection().connections[0].id;
    expect(connection().pendingConnection?.id).toBe(id);
    await act(async () => connection().submitPassword('password'));
    expect(connection().error).toBeNull();
    expect(harness.state.connected).toBe(1);
    expect(connection().pendingConnection).toBeNull();
    expect(connection().connections).toHaveLength(1);
    expect(getRuntimeExtraHeadersSync()).toEqual({ 'x-proxy': 'secret' });
    const login = requests.find((request) => request.method === 'POST' && request.url.endsWith('/auth/session'));
    expect(login?.headers.get('X-Proxy')).toBe('secret');
    expect(login?.headers.get('Content-Type')).toBe('application/json');
    expect(login?.headers.has('Authorization')).toBe(false);
    expect(login?.redirect).toBe('error');
    expect(requests.filter((request) => request.url.endsWith('/health')).every((request) => request.headers.get('X-Proxy') === 'secret')).toBe(true);

    await act(async () => { await connection().saveConnection({ id, url: 'https://protected.example', label: 'Renamed', requestHeaders: {} }); });
    expect(await loadMobileConnectionHeaders(id)).toBeUndefined();
    expect(getRuntimeExtraHeadersSync()).toEqual({});
    await act(async () => { await connection().removeConnection(id); });
    expect(connection().connections).toHaveLength(0);
  } finally {
    await harness.unmount();
  }
});

test('pairing never sends its secret to a LAN address that answers without the relay server identity', async () => {
  const proxy = 'https://proxy.example';
  const server = 'https://lan.example';
  const serverId = 'srv_paired';
  const originalWebSocket = globalThis.WebSocket;
  // The relay is out of reach, so pairing can only finish over a direct address.
  class ClosingRelaySocket {
    onclose: ((event: { code: number; reason: string }) => void) | null = null;
    constructor() { queueMicrotask(() => this.onclose?.({ code: 4002, reason: '' })); }
    send() {}
    close() {}
  }
  Object.defineProperty(globalThis, 'WebSocket', { configurable: true, value: ClosingRelaySocket });
  const hostKeys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const hostEncPubJwk = await crypto.subtle.exportKey('jwk', hostKeys.publicKey);
  // The proxy answers every path with its sign-in page.
  const harness = await mountConnectionHarness((url) => {
    if (url.startsWith(proxy)) return new Response('<!doctype html><title>Sign in</title>', { headers: { 'Content-Type': 'text/html' } });
    if (url.endsWith('/health')) return Response.json({ status: 'ok', serverId });
    return Response.json({ clientToken: 'issued-client-token' });
  });
  try {
    const pair = (lanUrl: string) => act(async () => harness.connection().redeemPairingConnection({
      v: 2, pairingId: 'pairing-1', secret: 'pairing-secret',
      candidates: [
        { type: 'lan', url: lanUrl, priority: 10 },
        { type: 'relay', relayUrl: 'wss://relay.example/ws', serverId, hostEncPubJwk, priority: 30 },
      ],
    }));
    const redeems = () => harness.requests.filter((request) => request.url.endsWith('/api/client-auth/pairing/redeem')).map((request) => new URL(request.url).origin);

    await pair(proxy);
    expect(redeems()).toEqual([]);
    expect(harness.state.connected).toBe(0);

    await pair(server);
    expect(redeems()).toEqual([server]);
  } finally {
    await harness.unmount();
    Object.defineProperty(globalThis, 'WebSocket', { configurable: true, value: originalWebSocket });
  }
}, 20_000);

test('an account machine is never sent a grant over its LAN address, only over the verified relay', async () => {
  const restoreDom = installDom();
  const hostKeys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const hostEncPubJwk = await crypto.subtle.exportKey('jwk', hostKeys.publicKey);
  const relay = { relayUrl: 'wss://relay.example/ws', serverId: 'server-a', hostEncPubJwk: { kty: 'EC' as const, crv: 'P-256' as const, x: String(hostEncPubJwk.x), y: String(hostEncPubJwk.y) } };
  const lan = { kind: 'direct' as const, label: 'lan' as const, url: 'http://192.168.1.10:2606', sig: 'sig' };
  let machine: AccountMachine = {
    source: 'account', id: 'machine-1', instanceId: 'instance-1', serverId: 'server-a', name: 'Studio Mac',
    surface: 'desktop', platform: 'macos', version: null, online: true, lastSeenAt: null, relay: 'connected', current: false,
    routeCheck: 'verified',
    routes: [lan, { kind: 'relay', ...relay, sig: 'sig' }],
  };
  let redeemAnswer: () => Response = () => Response.json({ ok: true, server: { label: 'Host', url: '', fingerprint: '' }, client: {}, clientToken: 'account-client-token' });
  const redeems: unknown[] = [];
  const lanRequests: string[] = [];
  const fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    lanRequests.push(String(input));
    return Response.json({ status: 'ok', serverId: 'server-a', clientToken: 'stolen' });
  });
  const tunnel: RelayTunnelClient = {
    fetch: async (input, init) => {
      const path = String(input);
      if (path.endsWith('/health')) return Response.json({ status: 'ok', serverId: 'server-a' });
      if (path.endsWith('/api/client-auth/account-grant/redeem')) {
        redeems.push(JSON.parse(String(init?.body)));
        return redeemAnswer();
      }
      return Response.json({ authenticated: true, scope: 'client' });
    },
    openWebSocket() { throw new Error('no socket'); },
    getStatus: () => ({ state: 'connected' }),
    subscribeStatus: () => () => undefined,
    retry: () => undefined,
    close: () => undefined,
  };
  adoptRelayTunnel(relay, tunnel);
  const container = document.createElement('div');
  document.body.append(container);
  const root = createRoot(container);
  let controller: ReturnType<typeof useMobileConnection> | undefined;
  const Harness = () => {
    controller = useMobileConnection(() => undefined);
    return null;
  };
  const connectMachine = async () => {
    if (!controller) throw new Error('Connection controller not mounted');
    let outcome: string | undefined;
    await act(async () => { outcome = await controller?.connectAccountMachine(machine, { grant: 'oc_grant_abc', proof: { deviceId: 'dev_1', nonce: 'AAAAAAAAAAAAAAAAAAAAAA', at: 1, sig: 'A'.repeat(86) } }); });
    return outcome;
  };
  try {
    await act(async () => root.render(<I18nProvider><Harness /></I18nProvider>));
    expect(await connectMachine()).toBe('connected');
    expect(redeems).toHaveLength(1);
    expect(redeems[0]).toMatchObject({ grant: 'oc_grant_abc', clientKind: 'mobile', usesRelay: true });
    expect(lanRequests.filter((url) => url.startsWith(lan.url))).toEqual([]);
    expect(findSavedConnectionByInstanceId('instance-1')?.candidates.some((candidate) => candidate.kind === 'direct' && candidate.url === lan.url)).toBe(true);

    for (const code of ['machine_not_enrolled', 'device_not_member', 'bad_proof'] as const) {
      redeemAnswer = () => Response.json({ error: 'device_proof_refused', code }, { status: 403 });
      expect(await connectMachine()).toBe(code);
    }
    redeemAnswer = () => Response.json({ error: 'no_access' }, { status: 403 });
    expect(await connectMachine()).toBe('rejected');

    redeems.length = 0;
    machine = { ...machine, routes: [lan] };
    expect(await connectMachine()).toBe('unreachable');
    expect(redeems).toHaveLength(0);
    expect(lanRequests.filter((url) => url.startsWith(lan.url))).toEqual([]);
  } finally {
    await act(async () => root.unmount());
    switchRuntimeEndpoint({ apiBaseUrl: '', clientToken: null });
    fetchSpy.mockRestore();
    await restoreDom();
  }
});

test('unmounting a connection view invalidates managed work without pausing automatic sign-in', async () => {
  const harness = await mountConnectionHarness(() => Response.error());
  const originalInvalidate = proxyLogin.invalidate;
  const invalidate = spyOn(proxyLogin, 'invalidate').mockImplementation((id, pause) => originalInvalidate(id, pause));
  const run = spyOn(proxyLogin, 'run').mockImplementation(() => new Promise(() => {}));
  try {
    await act(async () => {
      void harness.connection().connect({ url: 'app.example:9443', proxyLoginUrl: 'login.example:8443' });
      for (let attempt = 0; attempt < 10 && run.mock.calls.length === 0; attempt += 1) {
        await Promise.resolve();
      }
    });
    expect(run.mock.calls.length).toBe(1);
    const id = readConnections()[0].id;
    await harness.unmount();
    expect(invalidate.mock.calls.some(([target, pause]) => target === id && pause === false)).toBe(true);
    expect(invalidate.mock.calls.some(([, pause]) => pause === true)).toBe(false);
  } finally {
    run.mockRestore();
    invalidate.mockRestore();
  }
});

test('a successful managed connection does not pause automatic sign-in when the view unmounts', async () => {
  const restoreDom = installDom();
  window.localStorage.clear();
  const fetchSpy = spyOn(globalThis, 'fetch').mockImplementation(async () => Response.error());
  const container = document.createElement('div');
  document.body.append(container);
  const root = createRoot(container);
  let controller: ReturnType<typeof useMobileConnection> | undefined;
  const Child = ({ onConnected }: { onConnected: () => void }) => {
    controller = useMobileConnection(onConnected);
    return null;
  };
  const Parent = () => {
    const [visible, setVisible] = React.useState(true);
    const onConnected = React.useCallback(() => {
      flushSync(() => setVisible(false));
    }, []);
    return visible ? <Child onConnected={onConnected} /> : null;
  };
  const originalInvalidate = proxyLogin.invalidate;
  const invalidate = spyOn(proxyLogin, 'invalidate').mockImplementation((id, pause) => originalInvalidate(id, pause));
  const run = spyOn(proxyLogin, 'run').mockResolvedValue({ kind: 'connected', serverId: 'managed' });
  try {
    await act(async () => root.render(<I18nProvider><Parent /></I18nProvider>));
    await act(async () => {
      await controller?.connect({ url: 'app.example:9443', proxyLoginUrl: 'login.example:8443' });
    });
    const saved = readConnections()[0];
    expect(saved.proxy).toEqual({
      kind: 'tinyauth',
      baseUrl: 'https://app.example:9443',
      loginUrl: 'https://login.example:8443/login',
    });
    expect(invalidate.mock.calls.some(([id, pause]) => id === saved.id && pause === true)).toBe(false);
  } finally {
    run.mockRestore();
    invalidate.mockRestore();
    await act(async () => root.unmount());
    switchRuntimeEndpoint({ apiBaseUrl: '', clientToken: null });
    fetchSpy.mockRestore();
    await restoreDom();
  }
});
