import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from app import handler_for
from sanad.service import Service


class APITests(unittest.TestCase):
    def setUp(self):
        self.service = Service()
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), handler_for(self.service, 'test-token', 0))
        port = self.server.server_port
        self.server.RequestHandlerClass = handler_for(self.service, 'test-token', port)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = port
        self.origin = f'http://127.0.0.1:{port}'
        self.conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join, 2)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.conn.close)

    def get(self, path, headers=None):
        self.conn.request('GET', path, headers=headers or {})
        r = self.conn.getresponse()
        return r.status, r.read(), dict(r.getheaders())

    def post(self, path, obj, token='test-token', origin=None):
        self.conn.request('POST', path, json.dumps(obj), {'Content-Type':'application/json','X-SANAD-Token':token,'Origin':origin or self.origin})
        response = self.conn.getresponse()
        return response.status, json.loads(response.read())

    def test_dashboard_and_security_headers(self):
        status, content, headers = self.get('/')
        self.assertEqual(status, 200)
        self.assertIn(b'SANAD', content)
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])

    def test_bad_host(self):
        self.assertEqual(self.get('/api/snapshot', {'Host':'external.example'})[0], 403)

    def test_reject_cross_origin(self):
        self.assertEqual(self.post('/api/scenario', {'scenario':'incident'}, origin='https://example.com')[0], 403)

    def test_reject_bad_token(self):
        self.assertEqual(self.post('/api/scenario', {'scenario':'incident'}, token='no')[0], 403)

    def test_scenario_action_and_reports(self):
        self.assertEqual(self.post('/api/scenario', {'scenario':'incident'})[0], 200)
        self.service.tick(1); self.service.tick(2)
        self.assertEqual(self.post('/api/contain', {})[0], 200)
        status, data, headers = self.get('/api/report.json')
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(data)['contained'])
        self.assertIn('attachment', headers['Content-Disposition'])
        self.assertIn(b'severity', self.get('/api/report.csv')[1])

    def test_invalid_action(self):
        self.assertEqual(self.post('/api/scenario', {'scenario':'invalid'})[0], 400)
        self.assertEqual(self.post('/api/contain', {})[0], 400)
