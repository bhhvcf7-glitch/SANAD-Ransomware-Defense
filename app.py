"""SANAD local-only dashboard. No third-party Python runtime dependencies."""
import argparse
import csv
import hmac
import io
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from sanad.observer import DirectoryObserver
from sanad.service import Service
from sanad.scenarios import evaluate

ROOT = Path(__file__).resolve().parent / 'web'


def handler_for(service, token, port):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def send_data(self, body, mime, status=200, download=None):
            if isinstance(body, str):
                body = body.encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.send_header('Referrer-Policy', 'no-referrer')
            if download:
                self.send_header('Content-Disposition', f'attachment; filename="{download}"')
            self.end_headers()
            self.wfile.write(body)

        def respond(self, obj, status=200):
            self.send_data(json.dumps(obj, allow_nan=False), 'application/json; charset=utf-8', status)

        def safe_host(self):
            return self.headers.get('Host') in {f'127.0.0.1:{port}', f'localhost:{port}'}

        def do_GET(self):
            if not self.safe_host():
                return self.respond({'error': 'invalid host'}, 403)
            path = urlsplit(self.path).path
            static = {'/': ('index.html', 'text/html'), '/app.js': ('app.js', 'text/javascript'), '/style.css': ('style.css', 'text/css')}
            if path in static:
                name, mime = static[path]
                return self.send_data((ROOT / name).read_bytes(), mime + '; charset=utf-8')
            if path == '/api/session':
                return self.respond({'token': token})
            if path == '/api/snapshot':
                return self.respond(service.snapshot())
            if path == '/api/benchmark':
                return self.respond({'type': 'deterministic synthetic scenarios, not field validation', 'results': evaluate()})
            if path == '/api/report.json':
                return self.send_data(json.dumps(service.snapshot(), indent=2), 'application/json', download='sanad-report.json')
            if path == '/api/report.csv':
                output = io.StringIO()
                writer = csv.DictWriter(output, fieldnames=['at', 'title', 'detail', 'severity'])
                writer.writeheader()
                writer.writerows(service.snapshot()['timeline'])
                return self.send_data(output.getvalue(), 'text/csv; charset=utf-8', download='sanad-incidents.csv')
            return self.respond({'error': 'not found'}, 404)

        def do_POST(self):
            allowed_origin = {f'http://127.0.0.1:{port}', f'http://localhost:{port}'}
            if not self.safe_host() or self.headers.get('Origin') not in allowed_origin or not hmac.compare_digest(self.headers.get('X-SANAD-Token', ''), token):
                self.close_connection = True
                return self.respond({'error': 'forbidden'}, 403)
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 2048 or self.headers.get_content_type() != 'application/json':
                    self.close_connection = True
                    return self.respond({'error': 'invalid body'}, 400)
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict):
                    raise ValueError('expected JSON object')
                path = urlsplit(self.path).path
                if path == '/api/scenario':
                    service.select(body.get('scenario'))
                elif path == '/api/contain':
                    service.contain()
                elif path == '/api/resume':
                    service.resume()
                else:
                    return self.respond({'error': 'unknown action'}, 404)
                self.respond(service.snapshot())
            except (ValueError, TypeError) as exc:
                self.respond({'error': str(exc)}, 400)
    return Handler


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--port', type=int, default=8766)
    cli.add_argument('--watch', help='Explicitly scoped directory to observe, metadata only')
    cli.add_argument('--benchmark', action='store_true')
    args = cli.parse_args()
    if args.benchmark:
        print(json.dumps(evaluate(), indent=2))
        return
    if not 1024 <= args.port <= 65535:
        cli.error('port must be between 1024 and 65535')
    service = Service(DirectoryObserver(args.watch) if args.watch else None)
    stop = threading.Event()
    def pump():
        while not stop.is_set():
            service.tick()
            stop.wait(1)
    with ThreadingHTTPServer(('127.0.0.1', args.port), handler_for(service, secrets.token_urlsafe(32), args.port)) as server:
        worker = threading.Thread(target=pump, daemon=True)
        worker.start()
        print(f'SANAD listening locally at http://127.0.0.1:{args.port}', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            worker.join(timeout=3)


if __name__ == '__main__':
    main()
