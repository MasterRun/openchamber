"""Loopback-only HTTPS fixture. No upstream, persistent state or request logging."""

import json
import re
import ssl
import sys
import threading
import time
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


def origins(login, app):
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    for value in (login, app):
        if not re.fullmatch(rf"https://{label}(?:\.{label})+\.test(?::[1-9][0-9]{{0,4}})?", value):
            raise ValueError
    left, right = (urlsplit(value.removesuffix(':443')) for value in (login, app))
    parent = left.hostname.split('.', 1)[1]
    if (left.hostname == right.hostname or right.hostname.split('.', 1)[1] != parent
            or max(len(left.hostname), len(right.hostname)) > 253):
        raise ValueError
    return left, right, parent


def document(body):
    return ('<!doctype html><html><head><meta charset="utf-8">'
            '<meta name="fixture" content="oc-ios-v1"><title>Local fixture</title>'
            f'</head><body>{body}</body></html>').encode()


class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # Peer disconnects and invalid traffic must never dump request details.
        pass


def handler(login, app, parent):
    counts = dict(writes=0, sinks=0)
    marker = '='.join(('oc_fixture', 'oc-ios-v1'))
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        timeout = 6

        def log_message(self, *args):
            pass

        def send_error(self, code, *args):
            self.reply(code)

        def reply(self, code, body=b'', mime='text/html; charset=utf-8', **headers):
            self.send_response_only(code)
            self.send_header('Content-Type', mime)
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'none'; connect-src 'self'; "
                             "form-action 'self' " + app.geturl() + "; frame-ancestors 'none'; base-uri 'none'")
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def json(self, data):
            self.reply(200, json.dumps(data).encode(), 'application/json')

        def route(self):
            # Reject alternate request-target spellings, including normalized // paths.
            if self.requestline.split()[1] != self.path or 'Transfer-Encoding' in self.headers:
                return self.reply(400)
            site = next((site for site in (login, app)
                         if self.headers.get_all('Host') == [site.netloc]
                         and self.connection.fixture_host == site.hostname
                         and self.server.server_port == (site.port or 443)), None)
            if not site:
                return self.reply(421)
            get = self.command == 'GET'
            body = b''
            if not get and self.headers.get_all('Content-Length') == ['9']:
                body = self.rfile.read(9)
            if site == login:
                if self.path != '/fixture/login':
                    return self.reply(404)
                if get:
                    return self.reply(200, document('<form action="/fixture/login" method="post">'
                                                    '<button>Start synthetic session</button></form>'))
                if (self.headers.get_all('Origin') != [login.geturl()]
                        or self.headers.get_all('Content-Length') != ['0']):
                    return self.reply(400)
                return self.reply(303, Location=app.geturl() + '/fixture/return', **{
                    'Set-Cookie': f'{marker}; Domain={parent}; Path=/fixture/; Secure; HttpOnly; SameSite=Strict'
                })

            if self.path == '/fixture/sink':
                with lock:
                    counts['sinks'] += 1
                return self.reply(204)
            if get:
                if self.path == '/fixture/return':
                    return self.reply(200, document('Synthetic return'))
                if self.path == '/fixture/page':
                    return self.reply(200, document('Business probe'))
                if self.path == '/fixture/health':
                    marked = marker in self.headers.get('Cookie', '').split('; ')
                    return self.json(dict(authenticated=marked, fixture='oc-ios-v1'))
                if self.path == '/fixture/counts':
                    with lock:
                        snapshot = counts.copy()
                    return self.json(snapshot)
                if self.path == '/fixture/events':
                    self.reply(200, b'data: first\n\n', 'text/event-stream')
                    self.wfile.flush()
                    time.sleep(1.25)
                    return self.wfile.write(b'data: second\n\n')
            match = re.fullmatch(r'/fixture/write/(301|302|303|307|308)', self.path)
            if not get and match:
                types = self.headers.get_all('Content-Type', [])
                if (len(types) != 1 or not re.fullmatch(r'text/plain(?:\s*;\s*charset=(?:utf-8|"utf-8"))?', types[0], re.I)
                        or body != b'oc-ios-v1'):
                    return self.reply(400)
                with lock:
                    counts['writes'] += 1
                return self.reply(int(match[1]), Location=app.geturl() + '/fixture/sink')
            self.reply(404)

        do_GET = do_POST = route

    return Handler


@contextmanager
def serve(login, app, cert, key):
    left, right, parent = origins(login, app)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key, password=b'')

    def sni(sock, name, _context):
        if name not in (left.hostname, right.hostname):
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        sock.fixture_host = name

    context.sni_callback = sni
    routes = handler(left, right, parent)
    with ExitStack() as stack:
        for port in {left.port or 443, right.port or 443}:
            server = stack.enter_context(Server(('127.0.0.1', port), routes))
            server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(server.shutdown)
        yield


if __name__ == '__main__':
    try:
        with serve(*sys.argv[1:]):
            print('READY fixture', flush=True)
            threading.Event().wait()
    except KeyboardInterrupt:
        pass
    except Exception:
        sys.exit('FAIL fixture startup')
