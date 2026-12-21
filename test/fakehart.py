#!/usr/bin/env python3
# fake hart for tests: records every request (method, path with read_key redacted, headers, body size) in <log>, answers ok.
import http.server, sys, json, re
LOG = sys.argv[1]; FAIL = len(sys.argv) > 2 and sys.argv[2] == 'fail'
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get('content-length') or 0); body = self.rfile.read(n) if n else b''
        rec = {'m': 'POST', 'p': re.sub(r'read_key=[^&]*', 'read_key=<seen>', self.path), 'has_read_key_query': 'read_key=' in self.path,
               'read_hdr': self.headers.get('x-hart-read-key', ''), 'auth': self.headers.get('authorization', ''), 'ct': self.headers.get('content-type', ''), 'n': len(body)}
        if '/v1/data' in self.path: rec['body'] = body.decode()
        open(LOG, 'a').write(json.dumps(rec) + '\n')
        out = b'{"error":"boom"}' if FAIL else b'{"ok":true,"id":"o/a","url":"x"}'
        self.send_response(500 if FAIL else 200); self.send_header('content-type', 'application/json'); self.send_header('content-length', str(len(out))); self.end_headers(); self.wfile.write(out)
s = http.server.HTTPServer(('127.0.0.1', 0), H); print(s.server_address[1], flush=True); s.serve_forever()
