"""Run with Python 3.11+, OpenSSL and Node. No DNS, proxy or system trust."""

import json
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from http.client import HTTPSConnection
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request

from fixture import origins, serve


def check(ok):
    if not ok:
        raise AssertionError


def unused_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def check_tinyauth(request, login, app):
    global stage
    entry = app + '/fixture/page'
    query = '?' + urlencode({'redirect_uri': entry})
    stage = 'Tinyauth out-of-order documents'
    request(login, '/totp' + query, 403)
    request(login, '/continue' + query, 403)
    path = '/login' + query
    for screen, api, destination in (('/login', '/api/user/login', '/totp'),
                                     ('/totp', '/api/user/totp', '/continue'),
                                     ('/continue', None, None)):
        stage = 'Tinyauth invalid targets on ' + screen
        for bad in ('', query + '&redirect_uri=', query + '&redirect_uri=https%3A%2F%2Fother.test',
                    '?' + urlencode({'redirect_uri': entry.replace('https:', 'http:')}),
                    '?' + urlencode({'redirect_uri': 'https://app.oc.test/fixture/page'}),
                    '?' + urlencode({'redirect_uri': 'https://other.oc.test/fixture/page'}),
                    '?' + urlencode({'redirect_uri': app + '/fixture/sink'})):
            check(not request(login, screen + bad, 400))
        stage = 'Tinyauth document ' + screen
        html = request(login, path).decode()
        check(html.count('<script>') == 1)
        script = html.split('<script>')[1].split('</script>')[0]
        with subprocess.Popen(['node', Path(__file__).with_name('screen.mjs')], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding='utf-8') as child:
            try:
                print(json.dumps([path, script]), file=child.stdin, flush=True)
                if api:
                    stage = 'Tinyauth fetch ' + api
                    route, options = json.loads(child.stdout.readline())
                    check(route == api and options['method'] == 'POST' and options['redirect'] == 'error')
                    check(options['headers'] == {'Content-Type': 'application/json'})
                    stage = 'Tinyauth response ' + api
                    result = request(login, route, 200, options['body'].encode(), {'Origin': login, **options['headers']})
                    if screen == '/login':
                        check(result['totpPending'] is True)
                        request(login, '/continue' + query, 403)
                    print(json.dumps(result), file=child.stdin, flush=True)
                stage = 'Tinyauth navigation ' + screen
                child.stdin.close()
                calls = json.loads(child.stdout.readline())
                check(child.wait(timeout=5) == 0)
            finally:
                if child.poll() is None:
                    child.kill()
        if destination:
            check(calls == [['replace', destination + query]])
        else:
            check(calls == [['assign', entry]])
        path = calls[0][1]
    stage = 'Tinyauth business return'
    check(b'Business probe' in request(app, path.removeprefix(app)))
    print('PASS Tinyauth login -> /totp -> /continue -> exact app entry; invalid targets rejected')


def verify(directory):
    global stage
    stage = 'origin isolation'
    login = f'https://login.oc.test:{unused_port()}'
    app = f'https://app.oc.test:{unused_port()}'
    for invalid in (login, app + '/', app.replace('oc.', 'other.'), app.replace('https:', 'http:'),
                    app.replace('.test', '.invalid')):
        try:
            origins(login, invalid)
        except ValueError:
            continue
        raise AssertionError

    stage = 'ephemeral TLS'
    config, cert, key = (directory / name for name in ('local.cnf', 'local.crt', 'local.key'))
    config.write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n'
                      '[dn]\nCN=Local Fixture\n[ext]\nsubjectAltName=DNS:login.oc.test,DNS:app.oc.test\n'
                      'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n', encoding='ascii')
    subprocess.run(['openssl', 'req', '-config', config, '-newkey', 'rsa:2048', '-nodes', '-x509',
                    '-sha256', '-days', '1', '-keyout', key, '-out', cert], timeout=20, check=True,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cert)
    jar = CookieJar()

    def request(site, path, status=200, data=None, headers=None):
        check(site in (login, app))
        req = Request(site + (path if path.startswith('/') else '/fixture/' + path), data, headers or {})
        jar.add_cookie_header(req)
        conn = HTTPSConnection(req.host, context=tls, timeout=5)
        try:
            with socket.create_connection(('127.0.0.1', conn.port), timeout=5) as raw:
                conn.sock = tls.wrap_socket(raw, server_hostname=conn.host)
                conn.request(req.get_method(), req.selector, data, dict(req.header_items()))
                with conn.getresponse() as response:
                    check(response.status == status)
                    jar.extract_cookies(response, req)
                    if status in (301, 302, 303, 307, 308):
                        target = 'return' if site == login else 'sink'
                        check(response.getheader('Location') == app + '/fixture/' + target)
                    else:
                        check(response.getheader('Location') is None)
                    if path == 'events':
                        check(response.getheader('Content-Type') == 'text/event-stream')
                        check(response.readline() == b'data: first\n' and response.readline() == b'\n')
                        start = time.monotonic()
                        check(response.readline() == b'data: second\n' and response.readline() == b'\n')
                        check(time.monotonic() - start >= 1 and not response.read())
                        return
                    body = response.read()
                    if response.getheader('Content-Type') == 'application/json':
                        return json.loads(body)
                    return body
        finally:
            conn.close()

    with serve(login, app, cert, key):
        stage = 'fixed documents and routing'
        request(login, 'health', 404)
        request(app, 'login', 404)
        request(app, 'page?extra', 404)
        for site, path in ((login, 'login'), (app, 'page')):
            body = request(site, path)
            check(b'<meta name="fixture" content="oc-ios-v1">' in body.split(b'</head>')[0])
            check(b'<script' not in body and (path != 'login' or b'<button>' in body))
        stage = 'synthetic session'
        check(request(app, 'health') == dict(authenticated=False, fixture='oc-ios-v1'))
        request(login, 'login', 400, b'', {'Origin': app})
        request(login, 'login', 303, b'', {'Origin': login})
        check(len(jar) == 1 and all(c.secure and c.has_nonstandard_attr('HttpOnly') for c in jar))
        request(app, 'return')
        check(request(app, 'health') == dict(authenticated=True, fixture='oc-ios-v1'))
        print('PASS routing, documents and synthetic session')

        stage = 'SSE delivery'
        request(app, 'events')
        print('PASS separate SSE events at least one second apart')
        stage = 'write validation'
        plain = {'Content-Type': 'text/plain'}
        before = request(app, 'counts')
        request(app, 'write/301', 400, b'oc-ios-v2', plain)
        request(app, 'write/301', 400, b'oc-ios-v1', {'Content-Type': 'application/json'})
        request(app, 'write/304', 404, b'oc-ios-v1', plain)
        check(request(app, 'counts') == before)
        for code in (301, 302, 303, 307, 308):
            stage = f'redirect {code}'
            before = request(app, 'counts')
            headers = plain if code < 307 else {'Content-Type': 'text/plain;charset=UTF-8'}
            request(app, f'write/{code}', code, b'oc-ios-v1', headers)
            check(request(app, 'counts') == dict(writes=before['writes'] + 1, sinks=before['sinks']))
            print(f'PASS {code} writes +1, sinks +0')
        stage = 'sink counter control'
        before = request(app, 'counts')
        request(app, 'sink', 204)
        request(app, 'sink', 204, b'oc-ios-v1', plain)
        check(request(app, 'counts') == dict(writes=before['writes'], sinks=before['sinks'] + 2))
        print('PASS independent GET and POST sink control')
        jar = CookieJar()
        check_tinyauth(request, login, app)


if __name__ == '__main__':
    stage = 'setup'
    try:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            verify(Path(tmp))
    except Exception:
        sys.exit('FAIL ' + stage)
