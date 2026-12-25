export type ProxyTarget = {
  baseUrl: string;
  loginUrl: string;
  expectedServerId?: string;
};

export type ProxyPhase = 'health' | 'session' | 'password';

// Transport metadata, not a redirect-following request. Never forward the observed
// Location to the login window; open the configured loginUrl instead.
export type ProxyResponse = {
  url: string;
  status: number;
  location?: string;
  contentType?: string;
  json?: unknown;
  retryAfter?: string;
};

export type ProxyDecision =
  | { kind: 'health-ok'; serverId?: string }
  | { kind: 'rate-limited'; retryAfterSeconds?: number }
  | { kind: 'proxy-login' | 'manual' | 'identity-mismatch' | 'session-locked' | 'client-required'
      | 'tunnel-locked' | 'wrong-password' | 'verify-session' | 'ready' | 'unavailable' };

const httpsUrl = (value: string, base?: URL): URL | null => {
  try {
    const url = new URL(value, base);
    return url.protocol === 'https:' && !url.username && !url.password ? url : null;
  } catch {
    return null;
  }
};

const samePage = (url: URL | null, trusted: URL): boolean =>
  url?.origin === trusted.origin && url.pathname === trusted.pathname;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const nonEmpty = (value: unknown): value is string => typeof value === 'string' && value.trim().length > 0;

const healthDecision = (body: Record<string, unknown>, expected?: string): ProxyDecision => {
  if (body.status !== 'ok' || !nonEmpty(body.openchamberVersion) || !nonEmpty(body.runtime)) return { kind: 'manual' };
  const id = body.serverId;
  if (expected !== undefined && (!nonEmpty(expected) || id !== expected)) return { kind: 'identity-mismatch' };
  if (id === undefined) return { kind: 'health-ok' };
  return nonEmpty(id) ? { kind: 'health-ok', serverId: id } : { kind: 'manual' };
};

const sessionDecision = (status: number, body: Record<string, unknown>): ProxyDecision => {
  if (status === 401 && body.authenticated === false && body.locked === true) {
    if (body.tunnelLocked === true) return { kind: 'tunnel-locked' };
    return { kind: body.clientAuthRequired === true ? 'client-required' : 'session-locked' };
  }
  if (status !== 200 || body.authenticated !== true || body.locked || body.tunnelLocked || body.clientAuthRequired) {
    return { kind: 'manual' };
  }
  if (body.scope === 'client' || (body.scope === undefined && body.disabled === true)) return { kind: 'ready' };
  return { kind: body.scope === undefined ? 'client-required' : 'manual' };
};

export const classifyProxyResponse = (target: ProxyTarget, phase: ProxyPhase, response: ProxyResponse): ProxyDecision => {
  const base = httpsUrl(target.baseUrl);
  const login = httpsUrl(target.loginUrl);
  const url = httpsUrl(response.url);
  if (!base || !login || !url || base.search || base.hash) return { kind: 'manual' };
  const endpoint = new URL(base);
  endpoint.pathname = `${base.pathname.replace(/\/+$/, '')}/${phase === 'health' ? 'health' : 'auth/session'}`;
  const { status, location, json } = response;
  const mime = response.contentType?.split(';')[0]?.trim().toLowerCase();
  if (status === 200 && mime === 'text/html' && samePage(url, login)) return { kind: 'proxy-login' };
  if (url.href !== endpoint.href) return { kind: 'manual' };
  if ([301, 302, 303, 307, 308, 401, 403].includes(status) && location && samePage(httpsUrl(location, url), login)) {
    return { kind: 'proxy-login' };
  }
  if (status >= 500) return { kind: 'unavailable' };
  const body = mime === 'application/json' && isRecord(json) ? json : null;
  if (status === 429) {
    const seconds = response.retryAfter && /^\d+$/.test(response.retryAfter) ? Number(response.retryAfter) : body?.retryAfter;
    return typeof seconds === 'number' && Number.isSafeInteger(seconds) && seconds > 0
      ? { kind: 'rate-limited', retryAfterSeconds: seconds } : { kind: 'rate-limited' };
  }
  if (!body) return { kind: 'manual' };
  if (phase === 'health' && status === 200) return healthDecision(body, target.expectedServerId);
  if (phase === 'session') return sessionDecision(status, body);
  if (phase === 'password') {
    if (status === 401 && body.error === 'Invalid credentials') return { kind: 'wrong-password' };
    if (status === 200 && body.authenticated === true) return { kind: 'verify-session' };
  }
  return { kind: 'manual' };
};

type LoginOutcome = 'recheck-health' | 'paused' | 'stale' | 'manual' | 'blocked' | 'failed';
export type LoginStatus = 'returned' | 'cancelled' | 'blocked' | 'failed';
type OpenLogin = () => Promise<{ status: LoginStatus }>;

// One coordinator per mobile shell. Begin on selection/edit, not per request.
export const createProxyAuthCoordinator = () => {
  const paused = new Set<string>();
  let invalidate: (() => void) | undefined;

  const begin = (instanceId: string, options?: { manual?: boolean }) => {
    invalidate?.();
    if (options?.manual) paused.delete(instanceId);
    let current = true;
    let flight: Promise<LoginOutcome> | undefined;
    let attempted = false;
    let finish: ((result: LoginOutcome) => void) | undefined;
    const isCurrent = () => current && !paused.has(instanceId);
    invalidate = () => {
      current = false;
      finish?.('stale');
    };
    const cancel = () => {
      if (!current) return;
      paused.add(instanceId);
      finish?.('paused');
    };
    const authenticate = (open: OpenLogin): Promise<LoginOutcome> => {
      if (!current) return Promise.resolve('stale');
      if (!isCurrent()) return Promise.resolve('paused');
      if (flight) return flight;
      if (attempted) return Promise.resolve('manual');
      attempted = true;
      flight = new Promise<LoginOutcome>((resolve) => { finish = resolve; });
      void flight.then(() => { flight = undefined; });
      void Promise.resolve().then(async () => {
        if (!isCurrent()) return;
        const result = await open();
        if (!isCurrent()) return;
        if (result.status === 'cancelled') cancel();
        else if (result.status === 'blocked' || result.status === 'failed') finish?.(result.status);
        else finish?.(result.status === 'returned' ? 'recheck-health' : 'manual');
      }).catch(() => finish?.('manual'));
      return flight;
    };
    return { isCurrent, cancel, authenticate };
  };
  return { begin, invalidate: () => invalidate?.(), pause: (id: string) => paused.add(id) };
};

// Each attempt uses one transport only. A missing write response is ambiguous:
// native HTTP may still complete after a timeout. Never dispatch a second write.
export const requestProxyOnceWithFallback = async <T,>(
  method: string,
  primary: () => Promise<T | null>,
  fallback: () => Promise<T | null>,
  isCurrent: () => boolean,
): Promise<T | null> => {
  if (!isCurrent()) return null;
  const first = await primary().catch(() => null);
  if (!isCurrent()) return null;
  if (first !== null || !['GET', 'HEAD'].includes(method.toUpperCase())) return first;
  const second = await fallback().catch(() => null);
  return isCurrent() ? second : null;
};
