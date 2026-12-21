#!/usr/bin/env python3
"""Fake GitLab + EasyRedmine for test/links.sh. usage: linksrv.py <dir> <gitlab token> <redmine key>. Prints its port. Logs one line per request
(path, whether the right credential header was sent) to <dir>/requests.log, never the credential itself."""
import http.server, json, os, sys, urllib.parse
D, GTOK, RKEY = sys.argv[1], sys.argv[2], sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        gl_ok = self.headers.get('PRIVATE-TOKEN') == GTOK; rm_ok = self.headers.get('X-Redmine-API-Key') == RKEY
        open(os.path.join(D, 'requests.log'), 'a').write('%s gl_ok=%s rm_ok=%s\n' % (u.path + ('?' + u.query if u.query else ''), gl_ok, rm_ok))
        def fx(name, default='[]'):
            f = os.path.join(D, name)
            return open(f).read() if os.path.exists(f) else default
        if u.path.startswith('/api/v4/groups/'):
            if not gl_ok: return self.send(401, '{"message":"401 Unauthorized"}')
            kind = 'issues' if u.path.endswith('/issues') else 'mrs'
            return self.send(200, fx('gl_%s_%s.json' % (kind, q.get('search', [''])[0])))
        if u.path == '/search.json':
            if not rm_ok: return self.send(401, '{}')
            return self.send(200, fx('rm_search_%s.json' % q.get('q', [''])[0], '{"results":[]}'))
        if u.path.startswith('/issues/') and u.path.endswith('.json'):
            if not rm_ok: return self.send(401, '{}')
            return self.send(200, fx('rm_issue_%s.json' % u.path.split('/')[2].split('.')[0], '{}'))
        self.send(404, '{}')
s = http.server.HTTPServer(('127.0.0.1', 0), H)
print(s.server_address[1], flush=True)
s.serve_forever()
