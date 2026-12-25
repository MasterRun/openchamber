// Internal test pipe. Python owns HTTPS and the synthetic jars; no cookies enter JS.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const source = readFileSync(new URL('Checks.swift', import.meta.url), 'utf8');
const body = source.split('#"""')[1].split('"""#')[0];
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor;
const run = new AsyncFunction('phase', 'signedIn', 'fetch', 'window', 'document', body);
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
setTimeout(() => process.exit(1), 30000).unref();
const receive = async () => JSON.parse((await lines.next()).value);
const send = value => process.stdout.write(JSON.stringify(value) + '\n');
const window = {};
window.top = window;
const document = { querySelector: () => null, head: { querySelector: () => ({ content: 'oc-ios-v1' }) } };

async function fetch(path, options) {
    assert.equal(options.redirect, 'error');
    assert.equal(options.mode, 'same-origin');
    assert.equal(options.credentials, 'same-origin');
    assert.match(path, /^\/fixture\/(health|counts|events|write\/(301|302|303|307|308))$/);
    const route = path.slice('/fixture/'.length);
    if (route.startsWith('write/')) {
        assert.equal(options.method, 'POST');
        send([route, options.body, options.headers['Content-Type']]);
        assert.equal(await receive(), 'rejected');
        throw new TypeError(); // Simulate Fetch's redirect:error after the verified 3xx.
    }
    assert.equal(options.method, 'GET');
    send(route);
    if (route !== 'events') return Response.json(await receive());
    const encoder = new TextEncoder();
    const first = await receive();
    const stream = new ReadableStream({
        start(controller) {
            controller.enqueue(encoder.encode(first));
            let waiting = true;
            options.signal.addEventListener('abort', () => {
                if (waiting) send('cancel');
                controller.error(options.signal.reason);
            });
            setImmediate(async () => {
                if (options.signal.aborted) return;
                waiting = false;
                send('continue');
                controller.enqueue(encoder.encode(await receive()));
                controller.close();
            });
        }
    });
    return new Response(stream, { headers: { 'Content-Type': 'text/event-stream' } });
}

for (;;) {
    const step = await receive();
    if (!step) break;
    assert.equal(await run(...step, fetch, window, document), true);
    send('pass');
}
