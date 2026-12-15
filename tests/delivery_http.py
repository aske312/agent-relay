"""Loopback-only HTTP fixture for real legacy full and ranged downloads."""
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import secrets
import threading


@contextmanager
def controller(archive, envelope=b'', *, truncate_once=False, corrupt=False):
    credential = secrets.token_urlsafe(32)
    suffix = hashlib.sha256(archive).hexdigest() + '.tar.gz'
    requests = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_): pass

        def do_GET(self):
            if self.headers.get('Authorization') != 'Bearer ' + credential:
                self.send_error(401); return
            if self.path == '/relay-agent/releases/stable/metadata':
                body = envelope
                self.send_response(200)
            elif self.path == '/relay-agent/releases/stable/' + suffix:
                header = self.headers.get('Range')
                requests.append(header)
                if header:
                    match = re.fullmatch(r'bytes=(\d+)-(\d+)', header)
                    if not match:
                        self.send_error(416); return
                    start, end = map(int, match.groups())
                    if start >= len(archive) or end < start:
                        self.send_error(416); return
                    end = min(end, len(archive)-1)
                    body = archive[start:end+1]
                    self.send_response(206)
                    self.send_header('Content-Range', f'bytes {start}-{end}/{len(archive)}')
                else:
                    body = archive
                    self.send_response(200)
                if corrupt: body = bytes([body[0] ^ 1]) + body[1:]
            else:
                self.send_error(404); return
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            if truncate_once and len(requests) == 1 and self.path.endswith(suffix):
                body = body[:len(body)//2]
            self.wfile.write(body)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
    thread.start()
    try:
        yield {'url': f'http://127.0.0.1:{server.server_port}/relay-agent/releases',
               'credential': credential, 'host_id': 'a'*32}, requests
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)
