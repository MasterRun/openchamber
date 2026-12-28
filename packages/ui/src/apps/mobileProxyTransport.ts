import { classifyProxyResponse, createProxyAuthCoordinator, type LoginStatus, type ProxyPhase, type ProxyResponse } from './mobileProxyAuth';

export type ProxyPolicy = { kind: 'tinyauth'; baseUrl: string; loginUrl: string };
export type ProxyInstance = { id: string; proxy: ProxyPolicy; expectedServerId?: string };
type PasswordBody = {
  password: string;
  trustDevice: true;
  issueClientToken: true;
  clientLabel: string;
  clientKind: 'mobile';
  devicePlatform?: string;
  dedupeKey: string;
};
type Instance = { instanceId: string };
export type ProxyLoginPlugin = {
  open(input: Instance & { loginUrl: string; returnUrl: string }): Promise<{ status: LoginStatus }>;
  cancel(input: Instance): Promise<void>;
  clear(input: Instance): Promise<void>;
  request(input: Instance & { baseUrl: string; loginUrl: string; phase: ProxyPhase; body?: PasswordBody; expectedServerId?: string }): Promise<ProxyResponse & { runtimeReady?: boolean; lease?: string }>;
};

// Neither the QR parser nor normal direct URL inference can opt into this policy.
const normalizeProxyUrl = (raw: string, loginPage: boolean): URL | null => {
  const value = raw.trim();
  if (!value || value.startsWith('/') || /[\s\\?#@]|%(?:2f|5c|2e)|\/\.{1,2}(?:\/|$)/i.test(value)) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value) && !/^https:\/\//i.test(value)) return null;
  if (/^(?:https?|wss?|ftp|file|javascript|data):/i.test(value) && !/^https:\/\//i.test(value)) return null;
  try {
    const url = new URL(/^https:\/\//i.test(value) ? value : `https://${value}`);
    if (url.protocol !== 'https:' || !url.hostname || url.username || url.password || url.search || url.hash
      || url.hostname.endsWith('.') || url.hostname.includes('..')) return null;
    if (/%|\/\//.test(url.pathname) || url.pathname.split('/').some((part) => part === '.' || part === '..')) return null;
    if (loginPage && url.pathname === '/') url.pathname = '/login';
    return url;
  } catch {
    return null;
  }
};

export const proxyPolicy = (base: string, login: string): ProxyPolicy | null => {
  const business = normalizeProxyUrl(base, false);
  const page = normalizeProxyUrl(login, true);
  if (!business || !page) return null;
  if (business.href === page.href || /^\/(totp|continue)\/?$/.test(page.pathname)) return null;
  if (page.origin === business.origin && /^\/(totp|continue)\/?$/.test(business.pathname)) return null;
  const baseUrl = business.href.replace(/\/+$/, '');
  if ([baseUrl, `${baseUrl}/health`, `${baseUrl}/auth/session`].includes(page.href.replace(/\/+$/, ''))) return null;
  return { kind: 'tinyauth', baseUrl, loginUrl: page.href };
};

export const parseProxyPolicy = (value: unknown, address: string): ProxyPolicy | null => {
  if (!value || typeof value !== 'object' || !('kind' in value) || value.kind !== 'tinyauth'
    || !('baseUrl' in value) || value.baseUrl !== address || !('loginUrl' in value) || typeof value.loginUrl !== 'string') return null;
  return proxyPolicy(address, value.loginUrl);
};

export type ProxyResult = {
  kind: 'stale' | 'paused' | 'manual' | 'blocked' | 'failed' | 'unavailable' | 'identity-mismatch' | 'rate-limited' | 'wrong-password'
    | 'session-locked' | 'client-required' | 'tunnel-locked' | 'runtime-unavailable' | 'connected' | 'write-unknown';
  serverId?: string;
  detail?: string;
};
type Options = {
  manual?: boolean;
  openLogin?: boolean;
  body?: PasswordBody;
  current?: () => boolean;
  onActivated?: (instance: ProxyInstance) => void;
};

const runtimeTag = () => {
  try {
    const agent = globalThis.navigator?.userAgent ?? '';
    const match = /Chrome\/(\d+)/.exec(agent);
    const channel = /Android/i.test(agent) ? (globalThis.window?.ocProxyLogin ? 'wm' : 'cap') : '';
    return [match ? `wv${match[1]}` : '', channel].filter(Boolean).join('/');
  } catch {
    return '';
  }
};
const detailOf = (...parts: (string | undefined)[]) => {
  const text = parts.filter((part): part is string => Boolean(part)).join(' ');
  return text || undefined;
};

// A bridge timeout is not evidence that the server did not process a write.
const requestOnce = async (plugin: ProxyLoginPlugin, input: Parameters<ProxyLoginPlugin['request']>[0], signal: AbortSignal) => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let abort: (() => void) | undefined;
  let timedOut = false;
  const deadline = new Promise<null>((resolve) => {
    abort = () => resolve(null);
    signal.addEventListener('abort', abort, { once: true });
    timer = setTimeout(() => {
      timedOut = true;
      resolve(null);
      void plugin.cancel({ instanceId: input.instanceId }).catch(() => undefined);
    }, 15_000);
  });
  try {
    const response = await Promise.race([plugin.request(input), deadline]);
    if (!response) return { response: null, detail: detailOf(timedOut ? 'timeout-15s' : 'cancelled', runtimeTag()) };
    return { response };
  } catch (error) {
    return { response: null, detail: detailOf(error instanceof Error ? error.message : String(error), runtimeTag()) };
  } finally {
    clearTimeout(timer);
    if (abort) signal.removeEventListener('abort', abort);
  }
};

// Verify the native data path before publishing the endpoint. An overtaken
// attempt must never switch the app away from the user's newer selection.
type Activate = (instance: ProxyInstance, lease: string, signal: AbortSignal, current: () => boolean) => boolean | Promise<boolean>;
export const createProxyTransport = (plugin: ProxyLoginPlugin, activate?: Activate) => {
  const auth = createProxyAuthCoordinator();
  const clearing = new Set<string>();
  let active: { id: string; partition: string; stop: (pause: boolean) => void; result: Promise<ProxyResult> } | undefined;
  const invalidate = (id?: string, pause = false) => {
    if (!active || (id && active.id !== id)) return;
    const previous = active;
    active = undefined;
    previous.stop(pause);
    void plugin.cancel({ instanceId: previous.id }).catch(() => undefined);
  };
  const clear = async (id: string) => {
    if (clearing.has(id)) throw new Error('Sign-out in progress');
    clearing.add(id);
    invalidate(id, true);
    auth.pause(id);
    try {
      await plugin.clear({ instanceId: id });
    } finally {
      clearing.delete(id);
    }
  };

  const run = (instance: ProxyInstance, options: Options = {}): Promise<ProxyResult> => {
    const { id, proxy } = instance;
    const policy = parseProxyPolicy(proxy, proxy.baseUrl);
    if (!policy || !id.trim()) return Promise.resolve({ kind: 'manual' });
    if (clearing.has(id)) return Promise.resolve({ kind: 'paused' });
    const partition = JSON.stringify([id, policy.baseUrl, policy.loginUrl, instance.expectedServerId]);
    if (active && !options.manual) return active.partition === partition ? active.result : Promise.resolve({ kind: 'stale' });
    invalidate();
    const generation = auth.begin(id, { manual: options.manual });
    if (!generation.isCurrent()) return Promise.resolve({ kind: 'paused' });
    const current = () => generation.isCurrent() && (options.current?.() ?? true);
    const controller = new AbortController();
    const { baseUrl, loginUrl } = policy;
    const input = { instanceId: id, baseUrl, loginUrl };
    let openError: string | undefined;
    const login = () => generation.authenticate(async () => {
      try {
        return await plugin.open({ instanceId: id, loginUrl, returnUrl: baseUrl });
      } catch (error) {
        openError = error instanceof Error ? error.message : String(error);
        throw error;
      }
    });
    const execute = async (): Promise<ProxyResult> => {
      let serverId = instance.expectedServerId;
      let open = options.openLogin;
      let wrote = false;
      let phase: ProxyPhase = 'health';
      while (current()) {
        if (open) {
          const result = await login();
          if (result !== 'recheck-health') return { kind: result, detail: result === 'manual' ? detailOf(openError, runtimeTag()) : undefined };
          phase = 'health';
          open = false;
          continue;
        }
        const writing: boolean = phase === 'password';
        if (writing) wrote = true;
        const { response, detail } = await requestOnce(plugin, { ...input, phase, expectedServerId: serverId, ...(writing ? { body: options.body } : {}) }, controller.signal);
        if (!current()) break;
        if (!response) return { kind: writing ? 'write-unknown' : 'unavailable', detail };
        const decision = classifyProxyResponse({ baseUrl, loginUrl, expectedServerId: serverId }, phase, response);
        switch (decision.kind) {
          case 'proxy-login':
            open = true;
            break;
          case 'health-ok':
            serverId = decision.serverId;
            phase = 'session';
            break;
          case 'session-locked':
          case 'client-required':
            if (!options.body || wrote) return { kind: decision.kind, serverId };
            phase = 'password';
            break;
          case 'verify-session':
            phase = 'session';
            break;
          case 'ready': {
            const target = { ...instance, expectedServerId: serverId };
            const available = response.runtimeReady === true && response.lease && activate
              && await activate(target, response.lease, controller.signal, current);
            if (available) options.onActivated?.(target);
            if (controller.signal.aborted) return { kind: 'stale' };
            return { kind: available ? 'connected' : 'runtime-unavailable', serverId, detail: available ? undefined : detailOf(`http-${response.status}`, runtimeTag()) };
          }
          default:
            return { kind: decision.kind, detail: detailOf(`http-${response.status}`, runtimeTag()) };
        }
      }
      return { kind: 'stale' };
    };
    let stop!: (pause: boolean) => void;
    const stopped = new Promise<ProxyResult>((resolve) => {
      stop = (pause) => {
        controller.abort();
        if (pause) generation.cancel();
        else auth.invalidate();
        resolve({ kind: pause ? 'paused' : 'stale' });
      };
    });
    const result = Promise.race([stopped, Promise.resolve().then(execute)]).catch((): ProxyResult => ({ kind: 'unavailable' })).finally(() => {
      if (active?.stop === stop) active = undefined;
    });
    active = { id, partition, stop, result };
    return result;
  };
  return { run, invalidate, clear, pause: auth.pause };
};
