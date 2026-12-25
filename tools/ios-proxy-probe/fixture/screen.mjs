// One fresh page per process. Only Python makes network requests, after checking the destination.
import { createInterface } from 'node:readline';
import { runInNewContext } from 'node:vm';

const input = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
setTimeout(() => process.exit(1), 15000).unref();
const receive = async () => JSON.parse((await input.next()).value);
const [path, script] = await receive();
const button = {};
const calls = [];
const location = {
    search: path.slice(path.indexOf('?')),
    replace: url => calls.push(['replace', url]),
    assign: url => calls.push(['assign', url]),
};
runInNewContext(script, {
    document: { querySelector: selector => selector === 'button' ? button : null },
    window: { location }, URLSearchParams,
    async fetch(route, options) {
        console.log(JSON.stringify([route, options]));
        return Response.json(await receive());
    },
}, { timeout: 1000 });
await button.onclick?.();
console.log(JSON.stringify(calls));
await input.return();
