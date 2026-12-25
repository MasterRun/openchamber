"""Run the Swift-embedded checks against the sibling loopback fixture, without WebKit."""

import json
import socket
import ssl
import subprocess
import sys
import tempfile
from http.client import HTTPSConnection
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.request import Request

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'fixture'))
from check import unused_port
from fixture import serve


def require(condition):
    if not condition:
        raise AssertionError


def run(directory):
    global stage
    login = f'https://login.oc.test:{unused_port()}'
    app = f'https://app.oc.test:{unused_port()}'
    config, cert, key = (directory / name for name in ('fixture.cnf', 'fixture.crt', 'fixture.key'))
    config.write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n'
                      '[dn]\nCN=Joint Fixture\n[ext]\nsubjectAltName=DNS:login.oc.test,DNS:app.oc.test\n'
                      'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n', encoding='ascii')
    subprocess.run(['openssl', 'req', '-config', config, '-newkey', 'rsa:2048', '-nodes', '-x509',
                    '-sha256', '-days', '1', '-keyout', key, '-out', cert], timeout=20, check=True,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cert)
    shared, separate = CookieJar(), CookieJar()
    jar = shared

    def request(site, path, data=None, headers=None, redirect=None, events=None):
        req = Request(site + '/fixture/' + path, data, headers or {})
        jar.add_cookie_header(req)
        conn = HTTPSConnection(req.host, context=tls, timeout=5)
        try:
            with socket.create_connection(('127.0.0.1', conn.port), timeout=5) as raw:
                conn.sock = tls.wrap_socket(raw, server_hostname=conn.host)
                conn.request(req.get_method(), req.selector, data, dict(req.header_items()))
                with conn.getresponse() as response:
                    jar.extract_cookies(response, req)
                    if redirect:
                        require(response.status == redirect)
                        target = 'return' if site == login else 'sink'
                        require(response.getheader('Location') == app + '/fixture/' + target)
                        return 'rejected'
                    require(response.status == 200)
                    if events:
                        require(response.getheader('Content-Type') == 'text/event-stream')
                        events(response)
                        return
                    if response.getheader('Content-Type') == 'application/json':
                        return json.loads(response.read())
                    html = response.read()
                    require(b'<meta name="fixture" content="oc-ios-v1">' in html.split(b'</head>')[0])
                    require(b'<script' not in html)
                    if path == 'login':
                        require(b'<form action="/fixture/login" method="post">' in html)
        finally:
            conn.close()

    with serve(login, app, cert, key), subprocess.Popen(
            ['node', HERE / 'joint.mjs'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, encoding='utf-8') as child:
        def send(value):
            print(json.dumps(value), file=child.stdin, flush=True)

        def receive():
            return json.loads(child.stdout.readline())

        def stream(response):
            def event():
                send((response.readline() + response.readline()).decode('ascii'))
            event()
            action = receive()
            require(action == ('cancel' if stage == 'abort' else 'continue'))
            if action == 'continue':
                event()

        def check(label, phase, signed_in=False):
            global stage
            stage = label
            send([phase, signed_in])
            while True:
                action = receive()
                if action == 'pass':
                    print('PASS', label)
                    return
                if action in ('health', 'counts'):
                    send(request(app, action))
                elif action == 'events':
                    request(app, action, events=stream)
                else:
                    require(phase in (301, 302, 303, 307, 308) and action[0] == f'write/{phase}')
                    send(request(app, action[0], action[1].encode(), {'Content-Type': action[2]}, phase))

        try:
            stage = 'documents'
            request(app, 'page')
            check('baseline', 'health')
            request(login, 'login')
            check('cancel before submission', 'login')
            request(app, 'page')
            check('after cancel', 'health')
            request(login, 'login')
            check('form', 'login')
            stage = 'submit and return'
            request(login, 'login', b'', {'Origin': login}, 303)
            request(app, 'return')
            check('return', 'login')
            request(app, 'page')
            check('shared', 'health', True)
            for phase in (301, 302, 303, 307, 308, 'stream', 'abort'):
                check(str(phase), phase, True)
            jar = separate
            request(app, 'page')
            check('separate', 'health')
            jar = shared
            shared.clear()
            separate.clear()
            request(app, 'page')
            check('cleared', 'health')
            stage = 'shutdown'
            send(None)
            child.stdin.close()
            require(child.wait(timeout=5) == 0)
        finally:
            if child.poll() is None:
                child.kill()


if __name__ == '__main__':
    stage = 'temporary TLS'
    try:
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            run(Path(tmp))
    except Exception:
        sys.exit('FAIL ' + stage)
