// Older Android WebViews (Chromium < 103 / < 116) lack AbortSignal.timeout and
// AbortSignal.any. Several runtime and session requests call them directly, so a
// missing static throws before the request is even created.

type AbortSignalStatics = typeof AbortSignal & {
  timeout?: (milliseconds: number) => AbortSignal;
  any?: (signals: AbortSignal[]) => AbortSignal;
};

const abortReason = (name: string): unknown => {
  try {
    return new DOMException(name, name);
  } catch {
    return new Error(name);
  }
};

const installAbortSignalCompat = (): void => {
  const target = globalThis.AbortSignal as AbortSignalStatics | undefined;
  if (!target || typeof globalThis.AbortController !== 'function') return;
  if (typeof target.timeout !== 'function') {
    target.timeout = (milliseconds: number): AbortSignal => {
      const controller = new AbortController();
      setTimeout(() => controller.abort(abortReason('TimeoutError')), milliseconds);
      return controller.signal;
    };
  }
  if (typeof target.any !== 'function') {
    target.any = (signals: AbortSignal[]): AbortSignal => {
      const controller = new AbortController();
      const listeners: Array<{ signal: AbortSignal; listener: () => void }> = [];
      const detach = () => {
        for (const entry of listeners) entry.signal.removeEventListener('abort', entry.listener);
        listeners.length = 0;
      };
      for (const signal of signals) {
        if (signal.aborted) {
          controller.abort(signal.reason);
          return controller.signal;
        }
      }
      for (const signal of signals) {
        const listener = () => {
          detach();
          controller.abort(signal.reason);
        };
        signal.addEventListener('abort', listener, { once: true });
        listeners.push({ signal, listener });
      }
      return controller.signal;
    };
  }
};

installAbortSignalCompat();
