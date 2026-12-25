// Exercise the exact embedded function with in-memory responses, never a network.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const source = readFileSync(new URL('Checks.swift', import.meta.url), 'utf8');
const body = source.split('#"""')[1].split('"""#')[0];
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor;
const run = new AsyncFunction('phase', 'signedIn', 'fetch', 'window', 'document', body);
async function scenario(phase, fault = '') {
    const window = {};
    window.top = window;
    if (fault === 'bridge') window.webkit = { messageHandlers: { unexpected: {} } };
    const document = { querySelector: () => null, head: {
        querySelector: () => ({ content: fault === 'document' ? '' : 'oc-ios-v1' })
    } };
    let writes = 8, sinks = 4;
    async function fetch(path, options) {
        assert.equal(options.redirect, 'error');
        assert.equal(options.mode, 'same-origin');
        if (path === '/fixture/health') return Response.json({
            authenticated: fault !== 'anonymous', fixture: fault === 'marker' ? '' : 'oc-ios-v1'
        });
        if (path === '/fixture/counts') return Response.json({ writes, sinks });
        if (path === '/fixture/events') {
            return new Response(new ReadableStream({ start(controller) {
                const send = text => controller.enqueue(new TextEncoder().encode(text));
                send('data: fi');
                send('rst\r\n\r\n');
                const second = () => send('data: second\n\n');
                if (fault === 'buffer') second();
                const timer = setTimeout(second, 1050);
                options.signal.addEventListener('abort', () => {
                    clearTimeout(timer);
                    controller.error(options.signal.reason);
                });
            } }), { headers: { 'Content-Type': 'text/event-stream' } });
        }
        assert.equal(path, '/fixture/write/' + phase);
        assert.equal(options.method, 'POST');
        assert.equal(options.body, 'oc-ios-v1');
        assert.equal(options.headers['Content-Type'], 'text/plain');
        writes += fault === 'retry' ? 2 : fault === 'offline' ? 0 : 1;
        if (fault === 'sink') sinks++;
        if (fault === 'resolved') return new Response();
        throw new TypeError();
    }
    return run(phase, fault !== 'anonymous' || phase !== 'health', fetch, window, document);
}

for (const phase of ['login', 'health', 301, 302, 303, 307, 308, 'stream', 'abort']) {
    assert.equal(await scenario(phase), true);
}
assert.equal(await scenario('health', 'anonymous'), true);
for (const fault of ['anonymous', 'document', 'bridge', 'marker', 'retry', 'offline', 'sink', 'resolved']) {
    assert.equal(await scenario(307, fault), false);
}
for (const phase of ['stream', 'abort']) assert.equal(await scenario(phase, 'buffer'), false);
console.log('PASS: isolated function, 20 synthetic cases');
