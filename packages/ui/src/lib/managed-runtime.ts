import { z } from 'zod';
import { generateUuid } from './uuid';

const version = z.object({
  status: z.literal('ok'), openchamberVersion: z.string().trim().min(1), serverId: z.string().optional(),
});
const clientSession = z.object({
  authenticated: z.literal(true),
  scope: z.literal('client').optional(),
  locked: z.boolean().optional(),
  clientAuthRequired: z.boolean().optional(),
  disabled: z.boolean().optional(),
}).refine((session) => session.locked !== true && session.clientAuthRequired !== true
  && (session.scope === 'client' || (session.scope === undefined && session.disabled === true)));

type Binding = { instanceId: string; lease: string };
type Stream = Binding & { id: string };
export type ManagedPlugin = {
  send(input: Stream & { url: string; method: string; headers: Record<string, string>; body?: string }): Promise<
    { expired: true } | { status: number; json: unknown } | { status: number; headers: Record<string, string>; empty?: boolean }>;
  read(input: Stream): Promise<{ done: true } | { chunk: string }>;
  stop(input: Stream): Promise<void>;
  releaseRuntime(input: Binding): Promise<void>;
};

const encode = (bytes: Uint8Array): string => {
  let text = '';
  for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(text);
};

export const createManagedRuntime = (plugin: ManagedPlugin, binding: Binding, baseUrl: string, expired: () => void) => {
  let closed = false;
  const lifetime = new AbortController();
  const close = () => {
    if (closed) return;
    closed = true;
    lifetime.abort();
    void plugin.releaseRuntime(binding).catch(() => undefined);
  };
  const matches = (url: string) => url.startsWith(`${baseUrl}/`);
  const send = async (request: Request): Promise<Response> => {
    const { url, method, signal } = request;
    const metadata = method === 'GET' && (url === `${baseUrl}/health` || url === `${baseUrl}/auth/session`);
    if (!matches(url) || (!metadata && !url.startsWith(`${baseUrl}/api/`)) || request.headers.has('authorization') || request.headers.has('cookie')) {
      throw new TypeError('Unsupported managed request');
    }
    const input = { ...binding, id: generateUuid() };
    const check = () => {
      if (closed || signal.aborted) throw new DOMException('Request cancelled', 'AbortError');
    };
    check();
    const body = method !== 'GET' && method !== 'HEAD' && request.body ? encode(new Uint8Array(await request.arrayBuffer())) : undefined;
    check();
    let stopped = false;
    const stop = () => {
      if (stopped) return;
      stopped = true;
      signal.removeEventListener('abort', stop);
      lifetime.signal.removeEventListener('abort', stop);
      void plugin.stop(input).catch(() => undefined);
    };
    signal.addEventListener('abort', stop);
    lifetime.signal.addEventListener('abort', stop);
    try {
      const result = await plugin.send({ ...input, url, method, headers: Object.fromEntries(request.headers), body });
      check();
      if ('expired' in result) {
        close();
        expired();
        throw new Error('Sign-in required');
      }
      if ('json' in result) {
        stop();
        return new Response(JSON.stringify(result.json), {
          status: result.status,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (result.empty || method === 'HEAD' || [204, 205, 304].includes(result.status)) {
        stop();
        return new Response(null, result);
      }
      return new Response(new ReadableStream<Uint8Array>({
        async pull(controller) {
          try {
            check();
            const part = await plugin.read(input);
            check();
            if ('done' in part) {
              stop();
              controller.close();
            } else {
              controller.enqueue(Uint8Array.from(atob(part.chunk), (c) => c.charCodeAt(0)));
            }
          } catch {
            stop();
            check();
            controller.error(new TypeError('Managed stream failed'));
          }
        },
        cancel: stop,
      }), result);
    } catch {
      stop();
      check();
      throw new TypeError('Managed request failed');
    }
  };
  const verify = async (expectedServerId: string | undefined, signal: AbortSignal): Promise<boolean> => {
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(), 15_000);
    const abort = () => deadline.abort();
    signal.addEventListener('abort', abort, { once: true });
    try {
      const sessionResponse = await send(new Request(baseUrl + '/auth/session', {
        headers: { Accept: 'application/json', 'Cache-Control': 'no-store' }, signal: deadline.signal,
      }));
      const sessionMime = sessionResponse.headers.get('Content-Type')?.split(';')[0]?.trim().toLowerCase();
      if (sessionResponse.status !== 200 || sessionMime !== 'application/json') {
        await sessionResponse.body?.cancel();
        return false;
      }
      const session = clientSession.safeParse(await sessionResponse.json());
      if (!session.success || deadline.signal.aborted || closed) return false;
      const response = await send(new Request(baseUrl + '/api/version', {
        headers: { Accept: 'application/json', 'Cache-Control': 'no-store' }, signal: deadline.signal,
      }));
      const mime = response.headers.get('Content-Type')?.split(';')[0]?.trim().toLowerCase();
      if (response.status !== 200 || mime !== 'application/json') {
        await response.body?.cancel();
        return false;
      }
      const parsed = version.safeParse(await response.json());
      return !deadline.signal.aborted && !closed && parsed.success
        && (expectedServerId === undefined || parsed.data.serverId === expectedServerId);
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
      signal.removeEventListener('abort', abort);
    }
  };
  return { binding, baseUrl, matches, send, verify, close, signal: lifetime.signal };
};

export type ManagedRuntime = ReturnType<typeof createManagedRuntime>;
