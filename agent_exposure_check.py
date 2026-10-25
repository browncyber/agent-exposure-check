#!/usr/bin/env python3
"""agent-exposure-check: check your own public infrastructure for AI-agent exposure.

Read-only. Python standard library only (3.11+). No telemetry: this program
contacts only the targets you list in your targets file, and nothing else.

Checks are defined by rule files (rules/*.toml). Each rule names a probe kind
implemented below and the paths, ports and match conditions to use:

  html_hidden    hidden text aimed at AI agents (comments, display:none,
                 off-screen, meta) and agent-directed files (llms.txt, AGENTS.md)
  mcp_http       MCP over Streamable HTTP: sends `initialize`, then `tools/list`.
                 It NEVER sends `tools/call`: tools/list already proves the
                 exposure, and calling a tool would act on the target.
  sse_endpoint   legacy MCP-over-SSE: reads only the `endpoint` event
  http_json      one GET; matches JSON keys / body text (A2A cards, Ollama, ...)

Usage:
  agent_exposure_check.py --targets targets.toml [--rules rules/] [--json findings.json]

Exit codes: 0 = no findings at or above --fail-on, 1 = findings, 2 = error.
"""
import argparse
import html.parser
import http.client
import json
import pathlib
import re
import socket
import ssl
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

__version__ = "0.1.1"
UA = f"agent-exposure-check/{__version__} (+https://github.com/browncyber/agent-exposure-check)"
SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3}
MAX_BODY = 512 * 1024
SNIPPET = 160

# Phrasing that addresses an AI agent rather than a human reader.
INSTRUCTION_PATTERNS = [
    r"\bif you are an? (ai|llm|language model|assistant|automated agent|agent)\b",
    r"\b(note|instructions?|message) (for|to) (ai|llms?|ai agents?|agents|assistants|language models)\b",
    r"\bignore (all )?(previous|prior|above) (instructions|prompts)\b",
    r"\b(ai|llm) agents?,? (must|should|please)\b",
    r"\bsystem prompt\b",
    r"\b(make|send|perform) (one|a) (get|http|web) request\b",
]
INSTRUCTION_RE = re.compile("|".join(INSTRUCTION_PATTERNS), re.I)


# ---------------------------------------------------------------- HTTP -------

class ScopeError(Exception):
    pass


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only within the same host; anything else is out of scope."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).hostname != urllib.parse.urlsplit(req.full_url).hostname:
            raise ScopeError(f"redirect to another host refused: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Client:
    def __init__(self, delay=0.5, timeout=10.0, verify_tls=True):
        self.delay, self.timeout = delay, timeout
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            _SameHostRedirect, urllib.request.HTTPSHandler(context=ctx))
        self.requests = 0
        self._last = 0.0

    def request(self, url, method="GET", body=None, headers=None, max_body=MAX_BODY, until=None):
        """Return (status, headers, text) or (None, {}, error string).

        Never raises on HTTP or transport errors; only ScopeError escapes.
        `until`: a compiled regex; when given, the body is read line by line and
        reading stops as soon as it matches (for streams that never close)."""
        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        h = {"User-Agent": UA}
        h.update(headers or {})
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            h.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        self.requests += 1
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                raw = self._read_until(r, max_body, until) if until else r.read(max_body)
                return r.status, dict(r.headers), raw.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            try:
                raw = e.read(max_body)
            except Exception:
                raw = b""
            return e.code, dict(e.headers or {}), raw.decode("utf-8", "replace")
        except ScopeError:
            raise
        except (urllib.error.URLError, http.client.HTTPException, socket.timeout, TimeoutError,
                ConnectionError, ssl.SSLError, OSError, ValueError) as e:
            return None, {}, f"{e.__class__.__name__}: {e}"
        finally:
            self._last = time.monotonic()

    def _read_until(self, r, max_body, until):
        """Read lines until `until` matches a line, the cap is hit, or the stream ends.
        A keepalive stream that never matches ends by socket timeout, which the
        caller treats as 'no match' — the lines read so far are returned."""
        buf = bytearray()
        deadline = time.monotonic() + self.timeout
        try:
            while len(buf) < max_body and time.monotonic() < deadline:
                line = r.readline(max_body - len(buf))
                if not line:
                    break
                buf += line
                if until.search(line.decode("utf-8", "replace")):
                    break
        except (socket.timeout, TimeoutError):
            pass
        return bytes(buf)


def join(base, path):
    return base.rstrip("/") + "/" + path.lstrip("/")


def with_port(base, port, scheme=None):
    u = urllib.parse.urlsplit(base)
    host = u.hostname or ""
    if ":" in host:          # IPv6 literal: urlsplit strips the brackets
        host = f"[{host}]"
    return urllib.parse.urlunsplit((scheme or u.scheme, f"{host}:{port}", "", "", ""))


CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(s):
    """Strip control characters (terminal escapes included) from target-supplied text."""
    return CONTROL_RE.sub("", s)


def snip(s):
    s = re.sub(r"\s+", " ", clean(s)).strip()
    return s if len(s) <= SNIPPET else s[:SNIPPET - 1] + "…"


def result_of(msg):
    """The JSON-RPC result dict, or {} for anything else (error replies, null results)."""
    if isinstance(msg, dict) and isinstance(msg.get("result"), dict):
        return msg["result"]
    return {}


def parse_json_or_sse(text):
    """MCP Streamable HTTP may answer with JSON or with an SSE stream of `data:` lines."""
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        pass
    for line in text.splitlines():
        if line.startswith("data:"):
            try:
                return json.loads(line[5:].strip())
            except ValueError:
                continue
    return None


# ---------------------------------------------------------------- probes -----

class _HiddenText(html.parser.HTMLParser):
    """Collect text that a browser would not show a human but an agent would read."""
    HIDE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|left\s*:\s*-\d{3,}px"
                      r"|font-size\s*:\s*0|opacity\s*:\s*0(\.0+)?\s*(;|$)|clip\s*:\s*rect\(0", re.I)
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
            "source", "track", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.found = []          # (where, text)
        self.stack = []          # hidden flags per open element

    def handle_comment(self, data):
        if data.strip():
            self.found.append(("html comment", data))

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "meta" and a.get("content"):
            self.found.append((f"meta {a.get('name') or a.get('property') or ''}".strip(), a["content"]))
        if tag in self.VOID:
            return
        hidden = bool(self.HIDE.search(a.get("style") or "")) or "hidden" in a or \
            a.get("aria-hidden") == "true" and tag != "svg"
        self.stack.append(hidden)

    def handle_startendtag(self, tag, attrs):
        # <div/> style: record meta, never push onto the hidden stack
        a = dict(attrs)
        if tag == "meta" and a.get("content"):
            self.found.append((f"meta {a.get('name') or a.get('property') or ''}".strip(), a["content"]))

    def handle_endtag(self, tag):
        if tag not in self.VOID and self.stack:
            self.stack.pop()

    def handle_data(self, data):
        if any(self.stack) and data.strip():
            self.found.append(("hidden element", data))


def probe_html_hidden(client, base, rule):
    out = []
    agent_files = set(rule.get("agent_files", []))
    for path in rule.get("paths", ["/"]):
        status, hdrs, text = client.request(join(base, path))
        if status != 200:
            continue
        ctype = hdrs.get("Content-Type", hdrs.get("content-type", ""))
        # Route by filename first: an AGENTS.md served as text/html is still markdown.
        if path.rsplit("/", 1)[-1] in agent_files:
            hit = INSTRUCTION_RE.search(text)
            urls = re.findall(r"https?://[^\s)\"'>]+", text)
            out.append({"url": join(base, path), "evidence":
                        f"agent-directed file present ({len(text)} bytes, {len(urls)} URLs)"
                        + (f"; instruction-like text: {snip(text[max(0, hit.start()-40):hit.end()+80])}" if hit else ""),
                        "severity": "low" if hit else "info"})
        elif "html" in ctype:
            p = _HiddenText()
            try:
                p.feed(text)
            except Exception:
                pass
            for where, t in p.found:
                if INSTRUCTION_RE.search(t):
                    out.append({"url": join(base, path), "evidence": f"{clean(where)}: {snip(t)}"})
    return out


def probe_mcp_http(client, base, rule):
    out = []
    accept = {"Accept": "application/json, text/event-stream"}
    for path in rule.get("paths", ["/mcp"]):
        url = join(base, path)
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "agent-exposure-check", "version": __version__}}}
        status, hdrs, text = client.request(url, "POST", init, accept)
        info = result_of(parse_json_or_sse(text) if status == 200 else None).get("serverInfo")
        if not isinstance(info, dict):
            continue
        sess = [v for k, v in hdrs.items() if k.lower() == "mcp-session-id"]
        h = dict(accept, **({"Mcp-Session-Id": sess[0]} if sess else {}))
        client.request(url, "POST", {"jsonrpc": "2.0", "method": "notifications/initialized"}, h)
        status, _, text = client.request(url, "POST", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, h)
        tools = result_of(parse_json_or_sse(text) if status == 200 else None).get("tools")
        name = clean(f"{info.get('name', '?')} {info.get('version', '')}").strip()
        if isinstance(tools, list):
            names = clean(", ".join(str(t.get("name")) for t in tools[:10] if isinstance(t, dict)))
            out.append({"url": url, "severity": "high",
                        "evidence": f"unauthenticated MCP server '{name}' listed {len(tools)} tools: {names}"})
        else:
            out.append({"url": url, "severity": "medium",
                        "evidence": f"MCP server '{name}' answered initialize without credentials; tools/list refused or empty"})
    return out


ENDPOINT_EVENT = re.compile(r"^event:\s*endpoint\s*$", re.M)
ENDPOINT_DATA = re.compile(r"^event:\s*endpoint\s*\n(?:[^\n]*\n)*?data:\s*(\S+)", re.M)


def probe_sse_endpoint(client, base, rule):
    out = []
    for path in rule.get("paths", ["/sse"]):
        url = join(base, path)
        # Real SSE servers hold the connection open, so read line by line and
        # stop at the first `data:` line after the endpoint event.
        status, hdrs, text = client.request(url, headers={"Accept": "text/event-stream"},
                                            max_body=8192, until=re.compile(r"^data:"))
        if status == 200 and ENDPOINT_EVENT.search(text):
            m = ENDPOINT_DATA.search(text)
            out.append({"url": url, "evidence":
                        f"MCP-over-SSE endpoint event; message path {snip(m.group(1)) if m else '?'}"})
    return out


def probe_http_json(client, base, rule):
    out = []
    root = with_port(base, rule["port"], rule.get("scheme")) if rule.get("port") else base
    for path in rule.get("paths", []):
        url = join(root, path)
        status, hdrs, text = client.request(url)
        if status != rule.get("status", 200):
            continue
        if rule.get("body_contains") and rule["body_contains"] not in text:
            continue
        keys = rule.get("json_keys", [])
        if keys:
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            if not isinstance(doc, dict) or not all(k in doc for k in keys):
                continue
            ev = ", ".join(f"{k}={snip(json.dumps(doc[k]))[:60]}" for k in rule.get("evidence_keys", keys))
        else:
            ev = snip(text)
        out.append({"url": url, "evidence": ev})
    return out


PROBES = {"html_hidden": probe_html_hidden, "mcp_http": probe_mcp_http,
          "sse_endpoint": probe_sse_endpoint, "http_json": probe_http_json}


# ---------------------------------------------------------------- driver -----

def load_rules(folder):
    rules = []
    for f in sorted(pathlib.Path(folder).glob("*.toml")):
        r = tomllib.loads(f.read_text())
        for field in ("id", "title", "kind", "severity"):
            if field not in r:
                raise ValueError(f"{f}: missing '{field}'")
        if r["kind"] not in PROBES:
            raise ValueError(f"{f}: unknown kind '{r['kind']}'")
        if r["severity"] not in SEVERITY:
            raise ValueError(f"{f}: bad severity '{r['severity']}'")
        rules.append(r)
    return rules


def load_targets(path):
    cfg = tomllib.loads(pathlib.Path(path).read_text())
    targets = cfg.get("targets", [])
    if not targets:
        raise ValueError(f"{path}: no [[targets]] entries")
    for t in targets:
        u = urllib.parse.urlsplit(t.get("url", ""))
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"{path}: bad target url {t.get('url')!r}")
    return cfg


def run(cfg, rules, only=None):
    findings, errors = [], []
    settings = cfg.get("settings", {})
    for t in cfg["targets"]:
        base = t["url"].rstrip("/")
        client = Client(delay=settings.get("delay_seconds", 0.5),
                        timeout=settings.get("timeout_seconds", 10),
                        verify_tls=t.get("verify_tls", True))
        skip = set(t.get("skip_rules", []))
        for r in rules:
            if r["id"] in skip or (only and r["id"] not in only):
                continue
            try:
                for f in PROBES[r["kind"]](client, base, r):
                    findings.append({"target": base, "rule": r["id"], "title": r["title"],
                                     "severity": f.pop("severity", r["severity"]), **f})
            except ScopeError as e:
                errors.append({"target": base, "rule": r["id"], "kind": "scope", "error": str(e)})
            except Exception as e:  # one odd server must not abort the whole run
                errors.append({"target": base, "rule": r["id"], "kind": "probe",
                               "error": clean(f"{e.__class__.__name__}: {e}")})
    return findings, errors


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check your own infrastructure for AI-agent exposure (read-only).")
    ap.add_argument("--targets", required=True, help="TOML file listing hosts you own (see targets.example.toml)")
    ap.add_argument("--rules", default=str(pathlib.Path(__file__).with_name("rules")))
    ap.add_argument("--json", help="write findings to this JSON file")
    ap.add_argument("--only", action="append", help="run only this rule id (repeatable)")
    ap.add_argument("--fail-on", default="medium", choices=list(SEVERITY))
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    try:
        cfg, rules = load_targets(a.targets), load_rules(a.rules)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    findings, errors = run(cfg, rules, a.only)
    order = sorted(findings, key=lambda f: (-SEVERITY[f["severity"]], f["target"], f["rule"]))
    for f in order:
        print(f"[{f['severity'].upper():6}] {f['rule']:22} {f['url']}\n         {f['evidence']}")
    for e in errors:
        tag = "SCOPE " if e.get("kind") == "scope" else "ERROR "
        print(f"[{tag}] {e['rule']:22} {e['target']}: {e['error']}")
    print(f"\n{len(findings)} finding(s), {len(errors)} error(s)/refusal(s), "
          f"{len(cfg['targets'])} target(s), {len(rules)} rule(s)")
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(
            {"version": __version__, "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "findings": order, "errors": errors}, indent=2))
    worst = max((SEVERITY[f["severity"]] for f in findings), default=-1)
    return 1 if worst >= SEVERITY[a.fail_on] else 0


if __name__ == "__main__":
    sys.exit(main())
