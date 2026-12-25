import { z } from 'zod';
import type { ManagedPlugin } from '../lib/managed-runtime';
import { generateUuid } from '../lib/uuid';
import type { ProxyLoginPlugin } from './mobileProxyTransport';

type Channel = {
  postMessage(message: string): void;
  addEventListener(name: 'message', listener: (event: MessageEvent<unknown>) => void): void;
};
const reply = z.object({ key: z.string(), result: z.unknown().optional(), error: z.string().optional() });
const probe = z.object({
  url: z.string(), status: z.number().int(), contentType: z.string().optional(), json: z.unknown().optional(),
  location: z.string().optional(), runtimeReady: z.boolean().optional(), lease: z.string().optional(),
});
const response = z.union([
  z.object({ expired: z.literal(true) }),
  z.object({ status: z.number().int(), json: z.record(z.string(), z.unknown()) }),
  z.object({ status: z.number().int(), headers: z.record(z.string(), z.string()), empty: z.boolean() }),
]);
const login = z.object({ status: z.enum(['returned', 'blocked', 'cancelled', 'failed']) });
const chunk = z.object({ chunk: z.string() });

declare global {
  interface Window { ocProxyLogin?: Channel }
}

type Reply = z.infer<typeof reply>;
type Operation = 'open' | 'request' | 'cancel' | 'clear' | 'fetch' | 'read' | 'abort' | 'release';
type Target = { instanceId: string; transfer?: string };

export const androidProxyPlugin = (channel: Channel): ProxyLoginPlugin & ManagedPlugin => {
  const pending = new Map<string, (message: Reply) => void>();
  channel.addEventListener('message', (event) => {
    const text = z.string().safeParse(event.data);
    if (!text.success) return;
    let data: unknown;
    try { data = JSON.parse(text.data); } catch { return; }
    const parsed = reply.safeParse(data);
    if (!parsed.success) return;
    const { key } = parsed.data;
    pending.get(key)?.(parsed.data);
    pending.delete(key);
  });
  const invoke = <T>(op: Operation, input: Target, schema: z.ZodType<T>): Promise<T> => new Promise((resolve, reject) => {
    const key = generateUuid();
    pending.set(key, ({ result, error }) => {
      if (error) { reject(new Error(error)); return; }
      const parsed = schema.safeParse(result);
      if (parsed.success) resolve(parsed.data);
      else reject(new Error('invalid-native-result'));
    });
    try { channel.postMessage(JSON.stringify({ ...input, op, key })); }
    catch (error) { pending.delete(key); reject(error); }
  });
  const ack = z.object({}).transform(() => undefined);
  return {
    open: (input) => invoke('open', input, login),
    request: (input) => invoke('request', input, probe),
    cancel: (input) => invoke('cancel', input, ack),
    clear: (input) => invoke('clear', input, ack),
    send: ({ id, ...input }) => invoke('fetch', { ...input, transfer: id }, response),
    read: async ({ id, ...input }) => {
      const part = await invoke('read', { ...input, transfer: id }, chunk);
      return part.chunk ? part : { done: true };
    },
    stop: ({ id, ...input }) => invoke('abort', { ...input, transfer: id }, ack),
    releaseRuntime: (input) => invoke('release', input, ack),
  };
};

export const androidProxyChannel = (): Channel | undefined => globalThis.window?.ocProxyLogin;
