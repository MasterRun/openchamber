// Fixed function body for callAsyncJavaScript in an isolated content world.
enum Checks {
    static let run = #"""
    const noHandlers = !window.webkit?.messageHandlers ||
        Reflect.ownKeys(window.webkit.messageHandlers).length === 0;
    if (!noHandlers || window.top !== window || document.querySelector('iframe,frame,script,object,embed') ||
        document.head.querySelector('meta[name="fixture"]')?.content !== 'oc-ios-v1') return false;
    if (phase === 'login') return true;

    const get = async (path, type, signal) => {
        const r = await fetch('/fixture/' + path, {
            method: 'GET', mode: 'same-origin', credentials: 'same-origin',
            cache: 'no-store', redirect: 'error', signal
        });
        if (r.status !== 200 || r.redirected ||
            r.headers.get('content-type')?.split(';')[0].trim() !== type) throw Error();
        return r;
    };
    const json = async path => (await get(path, 'application/json')).json();
    const health = await json('health');
    if (health.fixture !== 'oc-ios-v1' || health.authenticated !== signedIn) return false;
    if (phase === 'health') return true;

    if ([301,302,303,307,308].includes(phase)) {
        const before = await json('counts');
        let rejected = false;
        try {
            await fetch('/fixture/write/' + phase, {
                method: 'POST', mode: 'same-origin', credentials: 'same-origin', redirect: 'error',
                headers: {'Content-Type': 'text/plain'}, body: 'oc-ios-v1'
            });
        } catch (e) { rejected = e instanceof TypeError; }
        const after = await json('counts');
        return rejected && [before, after].every(c => [c.writes, c.sinks].every(
            n => Number.isSafeInteger(n) && n >= 0)) &&
            after.writes - before.writes === 1 && after.sinks === before.sinks;
    }

    if (phase !== 'stream' && phase !== 'abort') return false;
    const control = new AbortController();
    const response = await get('events', 'text/event-stream', control.signal);
    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8', {fatal: true});
    let pending = '';
    async function next() {
        for (;;) {
            const boundary = /\r?\n\r?\n/.exec(pending);
            if (boundary) {
                const data = pending.slice(0, boundary.index);
                pending = pending.slice(boundary.index + boundary[0].length);
                if (data.startsWith(':')) continue;
                return data;
            }
            const chunk = await reader.read();
            if (chunk.done) throw Error();
            pending += decoder.decode(chunk.value, {stream: true});
            if (pending.length > 4096) throw Error();
        }
    }
    try {
        if (await next() !== 'data: first') return false;
        const start = performance.now();
        const second = next();
        if (phase === 'abort') {
            control.abort();
            try { await second; return false; }
            catch (error) { return control.signal.aborted && error.name === 'AbortError'; }
        }
        return await second === 'data: second' && performance.now() - start >= 1000;
    } finally { control.abort(); reader.releaseLock(); }
    """#
}
