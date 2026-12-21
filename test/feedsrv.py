#!/usr/bin/env python3
# tiny fake feed host for tests: /kev.json  /epss?cve=A,B  /v1/vulns/<id>   (prints its port, then serves)
import http.server, json, sys, urllib.parse, os
DIR = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body):
        b = body.encode(); self.send_response(code); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        n = int(self.headers.get('Content-Length', '0')); body = json.loads(self.rfile.read(n) or b'{}')
        if u.path == '/v1/querybatch':
            # fixture osvpkg_hits.json: {"<ecosystem>|<name>|<version>": ["ID", ...]}; every query is logged for the test
            hits = json.load(open(os.path.join(DIR, 'osvpkg_hits.json'))) if os.path.exists(os.path.join(DIR, 'osvpkg_hits.json')) else {}
            open(os.path.join(DIR, 'osvpkg_queries.log'), 'a').write(json.dumps(body['queries'], separators=(',', ':')) + '\n')
            res = [{'vulns': [{'id': i} for i in hits.get('%s|%s|%s' % (q['package']['ecosystem'], q['package']['name'], q['version']), [])]} for q in body['queries']]
            return self.send(200, json.dumps({'results': res}))
        self.send(404, '{}')
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == '/kev.json': return self.send(200, open(os.path.join(DIR, 'kev.json')).read())
        if u.path == '/epss':
            ids = urllib.parse.parse_qs(u.query).get('cve', [''])[0].split(',')
            return self.send(200, json.dumps({'data': [{'cve': i, 'epss': '0.50000', 'percentile': '0.90000'} for i in ids if i]}))
        if u.path.startswith('/v1/vulns/'):
            f = os.path.join(DIR, 'osv', u.path.split('/')[-1] + '.json')
            return self.send(200, open(f).read()) if os.path.exists(f) else self.send(404, '{}')
        if u.path == '/ChangeLog-8.php':
            b = open(os.path.join(DIR, 'phpnet.html')).read(); self.send_response(200); self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(b.encode()))); self.end_headers(); return self.wfile.write(b.encode())
        if u.path == '/nvd':
            q = urllib.parse.parse_qs(u.query)
            if self.headers.get('User-Agent', '').startswith('guet'): return self.send(400, '<html>Bad Request</html>')  # mimic NVD
            cid = q.get('cveId', ['CVE-2099-0100'])[0]
            tpl = open(os.path.join(DIR, 'nvd.json')).read().replace('@ID', cid)
            if 'virtualMatchString' in q: open(os.path.join(DIR, 'nvd_discovery_seen'), 'w').write('1')
            return self.send(200, tpl)
        if u.path == '/advisories':
            q = urllib.parse.parse_qs(u.query)
            eco = q.get('ecosystem', ['composer'])[0]; page = q.get('page', ['1'])[0]
            open(os.path.join(DIR, 'ghsa_affects_' + eco), 'w').write(q.get('affects', [''])[0])
            open(os.path.join(DIR, 'ghsa_pages_' + eco), 'a').write(page + '\n')
            for f in ('ghsa_%s_p%s.json' % (eco, page), 'ghsa_%s.json' % eco, 'ghsa.json'):
                if os.path.exists(os.path.join(DIR, f)):
                    return self.send(200, open(os.path.join(DIR, f)).read())
            return self.send(200, '[]')
        self.send(404, '{}')
s = http.server.HTTPServer(('127.0.0.1', 0), H)
print(s.server_address[1], flush=True)
s.serve_forever()
