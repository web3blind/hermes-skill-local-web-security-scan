#!/usr/bin/env python3
"""Local-only authorized web security scanner.

No third-party vulnerability APIs. Same-origin crawl by default.
Optional external CLI tools run only when explicitly enabled and already installed.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import hashlib
import html.parser
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

USER_AGENT = "LocalWebSecurityScan/1.0 (+authorized-local-scan)"
SECRET_PATTERNS = [
    ("generic_api_key", re.compile(r"(?i)(api[_-]?key|secret|token|bearer)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{16,})")),
    ("jwt_like", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key_marker", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----")),
]
COMMON_PATHS = [
    "/.env", "/.git/config", "/.git/HEAD", "/config.json", "/config.php",
    "/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql", "/phpinfo.php",
    "/server-status", "/actuator/env", "/actuator/health", "/debug", "/admin",
    "/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt",
]
SECURITY_HEADERS = {
    "strict-transport-security": "HSTS missing on HTTPS responses",
    "content-security-policy": "Content-Security-Policy missing",
    "x-content-type-options": "X-Content-Type-Options missing",
    "referrer-policy": "Referrer-Policy missing",
    "permissions-policy": "Permissions-Policy missing",
}

class LinkParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.scripts = []
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
        elif tag == "input" and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""), "type": a.get("type", "text")})

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

def norm_url(raw: str) -> str:
    if "://" not in raw:
        raw = "https://" + raw
    p = urllib.parse.urlparse(raw)
    if not p.hostname:
        raise SystemExit(f"Invalid target URL: {raw}")
    path = p.path or "/"
    return urllib.parse.urlunparse((p.scheme, p.netloc, path, "", "", ""))

def host_allowed(host: str, root: str, allow_hosts: set[str], include_subdomains: bool) -> bool:
    h = (host or "").lower().strip(".")
    root = root.lower().strip(".")
    if h == root or h in allow_hosts:
        return True
    return include_subdomains and h.endswith("." + root)

def redact(text: str, max_len: int = 500) -> str:
    text = text[:max_len]
    for _, rx in SECRET_PATTERNS:
        text = rx.sub("[REDACTED_SECRET]", text)
    return text

def add_finding(findings, severity, category, title, evidence=None, url=None):
    findings.append({
        "severity": severity,
        "category": category,
        "title": title,
        "url": url,
        "evidence": redact(evidence or ""),
    })

def resolve_host(host: str):
    ips = sorted({x[4][0] for x in socket.getaddrinfo(host, None)})
    return ips

def fetch(url: str, timeout: int, method="GET", headers=None):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(512_000)
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            return {"ok": True, "status": r.status, "headers": hdrs, "body": body, "url": r.geturl()}
    except urllib.error.HTTPError as e:
        body = e.read(128_000)
        return {"ok": False, "status": e.code, "headers": {k.lower(): v for k, v in e.headers.items()}, "body": body, "url": url, "error": str(e)}
    except Exception as e:
        return {"ok": False, "status": None, "headers": {}, "body": b"", "url": url, "error": repr(e)}

def tls_info(host: str, port: int, timeout: int):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            return {"version": ssock.version(), "cipher": ssock.cipher(), "cert": cert}

def run_cmd(argv, timeout, cwd=None):
    try:
        p = subprocess.run(argv, cwd=cwd, timeout=timeout, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return {"argv": argv, "exit_code": p.returncode, "output": p.stdout[-20000:]}
    except Exception as e:
        return {"argv": argv, "exit_code": None, "output": repr(e)}

def extract_same_origin_urls(text: str, base_url: str, root_host: str, allow_hosts: set[str], include_subdomains: bool):
    """Extract simple same-origin URLs/paths from HTML or JS text."""
    candidates = set()
    # Quoted absolute or root-relative paths commonly present in JS bundles.
    for m in re.finditer(r"['\"]((?:https?://[^'\"<>\\\s]+)|(?:/[A-Za-z0-9_./?&=%:@+~#-]{2,}))['\"]", text):
        raw = m.group(1)
        if raw.startswith("//"):
            continue
        absu = urllib.parse.urljoin(base_url, raw)
        p = urllib.parse.urlparse(absu)
        if p.scheme in ("http", "https") and host_allowed(p.hostname, root_host, allow_hosts, include_subdomains):
            candidates.add(urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", "", p.query, "")))
    return sorted(candidates)

def run_active_param_probes(url: str, timeout: int, findings):
    """Low-impact checks: reflected query params and basic open redirect indicators."""
    p = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(p.query, keep_blank_values=True)
    if not qs:
        return
    marker = "HERMES_SCAN_MARKER_9f3b7"
    redirect_param_names = {"next", "url", "redirect", "redirect_uri", "return", "return_url", "continue", "dest", "destination"}
    for key in list(qs)[:8]:
        mutated = {k: list(v) for k, v in qs.items()}
        mutated[key] = [marker]
        test_url = urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", "", urllib.parse.urlencode(mutated, doseq=True), ""))
        r = fetch(test_url, timeout)
        body = r["body"].decode("utf-8", "ignore")
        if marker in body:
            add_finding(findings, "medium", "input-reflection", f"Query parameter reflects input: {key}", f"marker reflected in response for {key}", test_url)
        if key.lower() in redirect_param_names:
            mutated[key] = ["https://example.invalid/hermes-open-redirect-test"]
            redir_url = urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", "", urllib.parse.urlencode(mutated, doseq=True), ""))
            rr = fetch(redir_url, timeout)
            loc = rr["headers"].get("location", "")
            if "example.invalid" in loc:
                add_finding(findings, "high", "open-redirect", f"Potential open redirect parameter: {key}", f"Location: {loc}", redir_url)

def main():
    ap = argparse.ArgumentParser(description="Authorized local-only web security scan (no third-party APIs).")
    ap.add_argument("target", help="Authorized target URL or hostname, e.g. https://example.test")
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--max-pages", type=int, default=None)
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--include-subdomains", action="store_true")
    ap.add_argument("--allow-host", action="append", default=[])
    ap.add_argument("--nmap-top-ports", action="store_true", help="Run local nmap -Pn -sV --top-ports 100 on target host if nmap exists")
    ap.add_argument("--nikto", action="store_true", help="Run local nikto against the URL if nikto exists")
    ap.add_argument("--nuclei-local-templates", help="Run local nuclei with this local templates directory; no template update")
    ap.add_argument("--active-probes", action="store_true", help="Run extra low-impact probes for reflected params and open redirects")
    ap.add_argument("--quality-profile", action="store_true", help="Recommended local profile: --max-pages 100 --active-probes --nmap-top-ports --nikto")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--allow-private-ip", action="store_true", help="Allow scanning targets resolving to private/loopback/link-local IPs (for explicitly authorized local/internal targets)")
    args = ap.parse_args()

    if args.quality_profile:
        args.max_pages = args.max_pages or 100
        args.active_probes = True
        args.nmap_top_ports = True
        args.nikto = True
    else:
        args.max_pages = args.max_pages or 20

    start_url = norm_url(args.target)
    pu = urllib.parse.urlparse(start_url)
    root_host = pu.hostname.lower()
    allow_hosts = {h.lower().strip('.') for h in args.allow_host}
    out_dir = Path(args.out_dir or f"webscan-{root_host}-{dt.datetime.utcnow().strftime('%Y%m%d-%H%M%S')}").resolve()

    plan = {
        "target": start_url,
        "root_host": root_host,
        "allow_hosts": sorted(allow_hosts),
        "include_subdomains": args.include_subdomains,
        "allow_private_ip": bool(args.allow_private_ip),
        "third_party_apis": False,
        "optional_tools": {
            "nmap_top_ports": bool(args.nmap_top_ports),
            "nikto": bool(args.nikto),
            "nuclei_local_templates": args.nuclei_local_templates or None,
            "active_probes": bool(args.active_probes),
        },
    }
    if args.dry_run:
        print(json.dumps({"dry_run": True, "plan": plan}, indent=2, ensure_ascii=False))
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "raw").mkdir(exist_ok=True)
    findings = []
    visited = []
    queue = [start_url]

    try:
        ips = resolve_host(root_host)
        plan["resolved_ips"] = ips
        private_ips = []
        for ip in ips:
            try:
                ip_obj = ipaddress.ip_address(ip)
                if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                    private_ips.append(ip)
            except ValueError:
                pass
        if private_ips and not args.allow_private_ip:
            raise SystemExit(
                "Target resolves to private/loopback/link-local IP(s). "
                "Use --allow-private-ip only for explicitly authorized local/internal targets."
            )
        for ip in private_ips:
            add_finding(findings, "medium", "scope", "Target resolves to private/loopback/link-local IP", ip, start_url)
    except Exception as e:
        add_finding(findings, "high", "dns", "DNS resolution failed", repr(e), start_url)

    if pu.scheme == "https":
        try:
            ti = tls_info(root_host, pu.port or 443, args.timeout)
            cert = ti.get("cert", {})
            not_after = cert.get("notAfter")
            if not_after:
                exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days = (exp - dt.datetime.utcnow()).days
                if days < 30:
                    add_finding(findings, "medium", "tls", f"TLS certificate expires soon ({days} days)", not_after, start_url)
            plan["tls"] = {"version": ti.get("version"), "cipher": ti.get("cipher"), "not_after": not_after}
        except Exception as e:
            add_finding(findings, "high", "tls", "TLS connection/certificate check failed", repr(e), start_url)

    while queue and len(visited) < args.max_pages:
        url = queue.pop(0)
        p = urllib.parse.urlparse(url)
        if not host_allowed(p.hostname, root_host, allow_hosts, args.include_subdomains):
            continue
        if url in visited:
            continue
        r = fetch(url, args.timeout)
        visited.append(url)
        body = r["body"]
        text = body.decode("utf-8", "ignore")
        raw_name = hashlib.sha256(url.encode()).hexdigest()[:16] + ".json"
        (out_dir / "raw" / raw_name).write_text(json.dumps({
            "url": url, "status": r["status"], "headers": r["headers"],
            "snippet": redact(text, 1200), "error": r.get("error")
        }, indent=2, ensure_ascii=False), encoding="utf-8")

        if r["status"] and r["status"] >= 500:
            add_finding(findings, "medium", "availability", f"Server error HTTP {r['status']}", url=url)
        hdrs = r["headers"]
        if p.scheme == "https":
            for h, msg in SECURITY_HEADERS.items():
                if h not in hdrs:
                    sev = "medium" if h in ("strict-transport-security", "content-security-policy") else "low"
                    add_finding(findings, sev, "headers", msg, url=url)
        if "x-frame-options" not in hdrs and "content-security-policy" in hdrs and "frame-ancestors" not in hdrs.get("content-security-policy", ""):
            add_finding(findings, "low", "headers", "No X-Frame-Options or CSP frame-ancestors", url=url)

        cors = fetch(url, args.timeout, method="GET", headers={"Origin": "https://evil.example"})
        acao = cors["headers"].get("access-control-allow-origin", "")
        acac = cors["headers"].get("access-control-allow-credentials", "")
        if acao == "*" and acac.lower() == "true":
            add_finding(findings, "high", "cors", "CORS wildcard with credentials", f"ACAO={acao} ACAC={acac}", url)
        elif acao == "https://evil.example":
            add_finding(findings, "medium", "cors", "CORS reflects arbitrary Origin", f"ACAO={acao}", url)

        for name, rx in SECRET_PATTERNS:
            if rx.search(text):
                add_finding(findings, "high", "secrets", f"Potential exposed secret pattern in response: {name}", rx.search(text).group(0), url)

        parser = LinkParser()
        try:
            parser.feed(text)
        except Exception:
            pass
        for form in parser.forms:
            names = {i.get("name", "").lower() for i in form.get("inputs", [])}
            if form.get("method") == "post" and not any("csrf" in n or "token" in n for n in names):
                add_finding(findings, "low", "forms", "POST form without obvious CSRF/token field", json.dumps(form), url)
        for link in parser.links + parser.scripts:
            absu = urllib.parse.urljoin(url, link)
            lp = urllib.parse.urlparse(absu)
            if lp.scheme in ("http", "https") and host_allowed(lp.hostname, root_host, allow_hosts, args.include_subdomains):
                clean = urllib.parse.urlunparse((lp.scheme, lp.netloc, lp.path or "/", "", lp.query, ""))
                if clean not in visited and clean not in queue and len(queue) + len(visited) < args.max_pages:
                    queue.append(clean)
        for discovered in extract_same_origin_urls(text, url, root_host, allow_hosts, args.include_subdomains):
            if discovered not in visited and discovered not in queue and len(queue) + len(visited) < args.max_pages:
                queue.append(discovered)
        if args.active_probes:
            run_active_param_probes(url, args.timeout, findings)

    base = f"{pu.scheme}://{pu.netloc}"
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(fetch, urllib.parse.urljoin(base, path), args.timeout): path for path in COMMON_PATHS}
        for fut in cf.as_completed(futs):
            path = futs[fut]
            r = fut.result()
            if r["status"] in (200, 206):
                body = r["body"][:2000].decode("utf-8", "ignore")
                if path in ("/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt"):
                    continue
                add_finding(findings, "high", "exposure", f"Sensitive/common path accessible: {path}", body, urllib.parse.urljoin(base, path))
            elif r["status"] in (401, 403) and path.startswith("/.git"):
                add_finding(findings, "low", "exposure", f"Protected sensitive path exists: {path}", f"HTTP {r['status']}", urllib.parse.urljoin(base, path))

    optional_outputs = []
    if args.nmap_top_ports:
        if shutil.which("nmap"):
            optional_outputs.append({"tool": "nmap", **run_cmd(["nmap", "-Pn", "-sV", "--top-ports", "100", root_host], 180)})
        else:
            add_finding(findings, "low", "tooling", "nmap requested but not installed")
    if args.nikto:
        if shutil.which("nikto"):
            optional_outputs.append({"tool": "nikto", **run_cmd(["nikto", "-host", start_url, "-nointeractive"], 600)})
        else:
            add_finding(findings, "low", "tooling", "nikto requested but not installed")
    if args.nuclei_local_templates:
        tdir = Path(args.nuclei_local_templates).expanduser().resolve()
        if not tdir.is_dir():
            add_finding(findings, "medium", "tooling", "nuclei template path not found", str(tdir))
        elif shutil.which("nuclei"):
            optional_outputs.append({"tool": "nuclei", **run_cmd(["nuclei", "-u", start_url, "-t", str(tdir), "-duc", "-ni", "-silent"], 900)})
        else:
            add_finding(findings, "low", "tooling", "nuclei requested but not installed")

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: severity_order.get(f["severity"], 9))
    result = {"plan": plan, "visited": visited, "findings": findings, "optional_tool_outputs": optional_outputs}
    (out_dir / "report.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    md = [f"# Local web security scan: {start_url}", "", f"Generated UTC: {dt.datetime.utcnow().isoformat()}Z", "", "## Scope", "", f"- root_host: `{root_host}`", f"- include_subdomains: `{args.include_subdomains}`", f"- allow_hosts: `{', '.join(sorted(allow_hosts)) or '-'}`", "- third-party APIs: `disabled`", "", "## Findings", ""]
    if not findings:
        md.append("No findings from built-in checks. This is not a guarantee of absence of vulnerabilities.")
    for i, f in enumerate(findings, 1):
        md += [f"### {i}. [{f['severity'].upper()}] {f['title']}", "", f"- category: `{f['category']}`", f"- url: `{f.get('url') or '-'}`"]
        if f.get("evidence"):
            md += ["- evidence:", "```", f["evidence"], "```"]
        md.append("")
    if optional_outputs:
        md += ["## Optional local tool outputs", ""]
        for o in optional_outputs:
            md += [f"### {o['tool']}", "", f"- exit_code: `{o.get('exit_code')}`", "```", redact(o.get("output", ""), 4000), "```", ""]
    (out_dir / "report.md").write_text("\n".join(md), encoding="utf-8")
    print(json.dumps({"out_dir": str(out_dir), "findings": len(findings), "visited": len(visited)}, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
