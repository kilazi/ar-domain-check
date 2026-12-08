#!/usr/bin/env python3
"""ar-domain-check: is a .ar domain really free to register?

Two sources are asked for every domain:

1. The registry whois (whois.nic.ar, port 43) says REGISTERED (with the expiry
   date) or "not registered". An empty answer usually means the server is
   rate-limiting you, so it is retried with a growing pause and never read as
   "free".
2. The registry's web checker (nic.ar/verificar-dominio) splits "not registered"
   into AVAILABLE and RESTRICTED (names the registry rules do not allow).

A domain is reported AVAILABLE only when both sources agree. Anything the tool
cannot prove is UNKNOWN, never AVAILABLE.

Output is TSV on stdout: domain <TAB> state <TAB> detail.
States: AVAILABLE, REGISTERED, RESTRICTED, UNKNOWN, INVALID.
Exit code: 0 when every domain got a clear answer, 3 when any is UNKNOWN or
INVALID, 2 on bad usage.

Standard library only, Python 3.8+.
"""
import argparse
import os
import re
import socket
import sys
import time
import urllib.parse
import urllib.request

__version__ = "0.1.0"

WHOIS_HOST = "whois.nic.ar"
WHOIS_PORT = 43
CHECKER_URL = "https://nic.ar/verificar-dominio"
USER_AGENT = "Mozilla/5.0 (compatible; ar-domain-check/%s)" % __version__

# The zones the registry's checker accepts. Longest first so ".com.ar" wins over ".ar".
ZONES = sorted(
    [".ar", ".bet.ar", ".com.ar", ".coop.ar", ".gob.ar", ".int.ar", ".mil.ar",
     ".musica.ar", ".mutual.ar", ".net.ar", ".org.ar", ".seg.ar", ".senasa.ar", ".tur.ar"],
    key=len, reverse=True)

LABEL = re.compile(r"^[a-z0-9áéíóúüñçàèìòùâêô]"
                   r"[a-z0-9\-áéíóúüñçàèìòùâêô]*$")


def split_domain(domain):
    """Return (name, zone) for a .ar domain, or None if it is not one the checker knows."""
    for zone in ZONES:
        if domain.endswith(zone):
            name = domain[: -len(zone)]
            if name and "." not in name and LABEL.match(name) and not name.endswith("-"):
                return name, zone
            return None
    return None


def normalize(raw):
    d = raw.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


# ---------------------------------------------------------------- source 1: whois

def whois_query(domain, host, port, timeout):
    """Raw whois query over TCP. Returns the reply text ('' on any network error)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(ascii_name(domain).encode("ascii") + b"\r\n")
            chunks = []
            while True:
                b = s.recv(65536)
                if not b:
                    break
                chunks.append(b)
        return b"".join(chunks).decode("utf-8", "replace")
    except (OSError, UnicodeError):
        return ""


def ascii_name(domain):
    """Punycode form for names with accents or n-tilde; the name itself otherwise."""
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError:
        return domain


def parse_whois(domain, text):
    """('REGISTERED', expiry) / ('NOT_REGISTERED', '') / ('EMPTY', '')."""
    names = "|".join(re.escape(n) for n in {domain, ascii_name(domain)})
    if re.search(r"^domain:\s*(?:" + names + r")\s*$", text, re.I | re.M):
        exp = re.search(r"^expire:\s*(\S+)", text, re.M)
        return "REGISTERED", exp.group(1) if exp else ""
    if re.search(r"no se encuentra registrado", text, re.I):
        return "NOT_REGISTERED", ""
    return "EMPTY", ""


def whois_state(domain, cfg):
    """Ask whois until it gives a real answer. Silence is never taken as 'free'."""
    for attempt in range(cfg.whois_tries):
        state, exp = parse_whois(domain, whois_query(domain, cfg.whois_host, cfg.whois_port, cfg.timeout))
        if state != "EMPTY":
            return state, exp
        if attempt + 1 < cfg.whois_tries:
            cfg.sleep(cfg.backoff * (1 + attempt))
    return "NO_ANSWER", ""


# ---------------------------------------------------------------- source 2: web checker

def checker_fetch(name, zone, url, timeout):
    data = urllib.parse.urlencode({"txtBuscar": name, "cmbZonas": zone}).encode()
    req = urllib.request.Request(url, data=data, headers={
        "Content-Type": "application/x-www-form-urlencoded", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def parse_checker(body):
    if re.search(r"restringido para su registro", body, re.I):
        return "RESTRICTED"
    if re.search(r"no est\S* disponible para registrarlo", body, re.I):
        return "REGISTERED"
    if re.search(r"disponible para registrarlo", body, re.I):
        return "AVAILABLE"
    return "UNPARSED"


def checker_state(domain, cfg):
    name, zone = split_domain(domain)
    for attempt in range(cfg.checker_tries):
        try:
            return parse_checker(checker_fetch(name, zone, cfg.checker_url, cfg.timeout))
        except Exception:
            if attempt + 1 < cfg.checker_tries:
                cfg.sleep(cfg.backoff * (1 + attempt))
    return "NO_ANSWER"


# ---------------------------------------------------------------- verdict

def check(domain, cfg):
    """Return (domain, state, detail)."""
    domain = normalize(domain)
    if not split_domain(domain):
        return domain, "INVALID", "not a .ar domain the registry checks"
    w, exp = whois_state(domain, cfg)
    if w == "REGISTERED":
        return domain, "REGISTERED", "whois: registered" + (", expires " + exp if exp else "")
    if cfg.whois_only:
        if w == "NOT_REGISTERED":
            return domain, "UNKNOWN", "whois: not registered; checker skipped (may be RESTRICTED)"
        return domain, "UNKNOWN", "whois: no answer after %d tries" % cfg.whois_tries
    cfg.sleep(cfg.gap)
    c = checker_state(domain, cfg)
    if c == "RESTRICTED":
        return domain, "RESTRICTED", "checker: restricted by registry rules (whois: %s)" % _w(w)
    if c == "REGISTERED":
        return domain, "REGISTERED", "checker: not available (whois: %s)" % _w(w)
    if c == "AVAILABLE" and w == "NOT_REGISTERED":
        return domain, "AVAILABLE", "whois: not registered + checker: available"
    return domain, "UNKNOWN", "whois: %s, checker: %s" % (_w(w), _c(c))


def _w(w):
    return {"NOT_REGISTERED": "not registered", "NO_ANSWER": "no answer"}.get(w, w.lower())


def _c(c):
    return {"NO_ANSWER": "no answer", "UNPARSED": "unreadable page"}.get(c, c.lower())


# ---------------------------------------------------------------- CLI

def read_domains(args):
    items = list(args.domains)
    if args.file:
        fh = sys.stdin if args.file == "-" else open(args.file, encoding="utf-8")
        items += [ln for ln in fh.read().splitlines()]
    elif not items and not sys.stdin.isatty():
        items += sys.stdin.read().splitlines()
    out = []
    for ln in items:
        ln = ln.split("#", 1)[0].strip()
        if ln:
            out.extend(p for p in re.split(r"[\s,;]+", ln) if p)
    return out


def build_parser():
    env = os.environ.get
    p = argparse.ArgumentParser(
        prog="ar-domain-check",
        description="Is a .ar domain really free? Asks the registry whois and the registry's "
                    "web checker, and says AVAILABLE only when both agree. TSV out.")
    p.add_argument("domains", nargs="*", help="domains, e.g. mitienda.com.ar (or pass a list on stdin)")
    p.add_argument("-f", "--file", help="read domains from a file, one per line ('-' = stdin)")
    p.add_argument("--header", action="store_true", help="print a TSV header line first")
    p.add_argument("--whois-only", action="store_true", help="skip the web checker (cannot prove AVAILABLE)")
    p.add_argument("--delay", type=float, default=float(env("AR_DOMAIN_CHECK_DELAY", "3")),
                   help="seconds between domains (default 3, be kind to the registry)")
    p.add_argument("--tries", type=int, default=int(env("AR_DOMAIN_CHECK_TRIES", "4")),
                   help="whois attempts before giving up (default 4)")
    p.add_argument("--timeout", type=float, default=30, help="network timeout in seconds (default 30)")
    p.add_argument("--whois-host", default=env("AR_DOMAIN_CHECK_WHOIS", WHOIS_HOST), help=argparse.SUPPRESS)
    p.add_argument("--whois-port", type=int, default=int(env("AR_DOMAIN_CHECK_WHOIS_PORT", WHOIS_PORT)),
                   help=argparse.SUPPRESS)
    p.add_argument("--checker-url", default=env("AR_DOMAIN_CHECK_URL", CHECKER_URL), help=argparse.SUPPRESS)
    p.add_argument("--backoff", type=float, default=float(env("AR_DOMAIN_CHECK_BACKOFF", "4")),
                   help=argparse.SUPPRESS)
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    domains = read_domains(args)
    if not domains:
        build_parser().print_usage(sys.stderr)
        print("ar-domain-check: give at least one domain, e.g. ar-domain-check mitienda.com.ar", file=sys.stderr)
        return 2
    args.whois_tries = max(1, args.tries)
    args.checker_tries = 3
    args.gap = min(2.0, args.delay)
    args.sleep = time.sleep
    if args.header:
        print("domain\tstate\tdetail", flush=True)
    unclear = False
    for i, d in enumerate(domains):
        if i:
            time.sleep(args.delay)
        dom, state, detail = check(d, args)
        unclear |= state in ("UNKNOWN", "INVALID")
        print("%s\t%s\t%s" % (dom, state, detail), flush=True)
    return 3 if unclear else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
