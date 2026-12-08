#!/usr/bin/env python3
"""Offline smoke test: a fake whois server and a fake checker page, made-up domains,
the real CLI in a subprocess. Run: python3 test/smoke.py"""
import http.server, os, socket, socketserver, subprocess, sys, threading, urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# made-up domains -> (whois reply, checker page). None = server stays silent.
REG = "domain:\t\t%s\nregistrant:\t00000000000\nexpire:\t\t2031-01-15 00:00:00\n"
FREE = "El dominio no se encuentra registrado en NIC Argentina\n"
PAGE = {"av": '<p class="disponible">El dominio está disponible para registrarlo </p>',
        "no": '<p class="nodisponible">El dominio no está disponible para registrarlo.</p>',
        "rs": '<div class="alert">El dominio está restringido para su registro según la Normativa Vigente.</div>',
        "??": "<html>maintenance</html>"}
CASES = {
    "panaderia-ejemplo.com.ar": (REG, "no", "REGISTERED"),
    "libre-ejemplo.ar":         (FREE, "av", "AVAILABLE"),
    "reservado-ejemplo.ar":     (FREE, "rs", "RESTRICTED"),
    "mudo-ejemplo.com.ar":      (None, "av", "UNKNOWN"),      # whois never answers: no AVAILABLE from silence
    "raro-ejemplo.net.ar":      (FREE, "??", "UNKNOWN"),      # checker page unreadable
    "lento-ejemplo.org.ar":     ("FLAKY", "av", "AVAILABLE"), # empty first, answers on retry
    "ejemplo.com":              (FREE, "av", "INVALID"),
}
hits = {}

class Whois(socketserver.BaseRequestHandler):
    def handle(self):
        q = self.request.recv(1024).decode().strip()
        hits[q] = hits.get(q, 0) + 1
        reply = CASES.get(q, (FREE,))[0]
        if reply == "FLAKY":
            reply = "" if hits[q] == 1 else FREE
        elif reply and "%s" in reply:
            reply = reply % q
        if reply:
            self.request.sendall(reply.encode())

class Checker(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        f = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        dom = f["txtBuscar"][0] + f["cmbZonas"][0]
        body = PAGE[CASES.get(dom, (None, "??"))[1]].encode()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

def serve(srv):
    threading.Thread(target=srv.serve_forever, daemon=True).start(); return srv.server_address[1]

socketserver.ThreadingTCPServer.allow_reuse_address = True
wport = serve(socketserver.ThreadingTCPServer(("localhost", 0), Whois))
cport = serve(http.server.ThreadingHTTPServer(("localhost", 0), Checker))

cmd = [sys.executable, os.path.join(ROOT, "ar_domain_check.py"), "--header", "--delay", "0", "--tries", "3",
       "--backoff", "0.05", "--timeout", "3", "--whois-host", "localhost", "--whois-port", str(wport),
       "--checker-url", "http://localhost:%d/" % cport] + list(CASES)
r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
print(r.stdout, end="")
rows = [l.split("\t") for l in r.stdout.splitlines()[1:]]
got = {row[0]: row[1] for row in rows}
bad = [(d, c[2], got.get(d)) for d, c in CASES.items() if got.get(d) != c[2]]
if r.stdout.splitlines()[0] != "domain\tstate\tdetail": bad.append(("header", "", ""))
if r.returncode != 3: bad.append(("exit code", 3, r.returncode))
if hits.get("mudo-ejemplo.com.ar") != 3: bad.append(("silent whois retried", 3, hits.get("mudo-ejemplo.com.ar")))
if "2031-01-15" not in r.stdout: bad.append(("expiry shown", "", ""))
# a list on stdin works too
r2 = subprocess.run(cmd[:cmd.index("--checker-url") + 2], input="# my list\nlibre-ejemplo.ar\n", capture_output=True, text=True, timeout=30)
if "libre-ejemplo.ar\tAVAILABLE" not in r2.stdout or r2.returncode != 0: bad.append(("stdin", r2.stdout, r2.returncode))
if bad:
    print("FAIL", bad, r.stderr, file=sys.stderr); sys.exit(1)
print("smoke: ok (%d cases)" % (len(CASES) + 1))
