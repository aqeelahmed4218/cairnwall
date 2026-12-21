"""Backtest Rule Builder conditions against recorded traffic before deploying them to Coraza.

The evaluation mirrors the SecLang the Rule Builder generates (same variables, operators and
transformations). It is an approximation of Coraza's behaviour - close for these operators, but the
final word is always the WAF itself after deployment.
"""

import html
import ipaddress
import json
import re
from urllib.parse import parse_qsl, unquote_plus, urlsplit

VARIABLES = {
    "ARGS": "Parameter values (query + body)", "ARGS_NAMES": "Parameter names", "REQUEST_URI": "Full URI (path + query)",
    "REQUEST_FILENAME": "Path only", "REQUEST_BODY": "Raw body", "REQUEST_METHOD": "HTTP method",
    "REQUEST_HEADERS:User-Agent": "User-Agent header", "REQUEST_HEADERS:Referer": "Referer header",
    "REQUEST_COOKIES": "Cookie values", "REMOTE_ADDR": "Client IP",
}
OPERATORS = ("rx", "contains", "streq", "beginsWith", "endsWith", "pm", "ipMatch")
TRANSFORMS = ("urlDecodeUni", "htmlEntityDecode", "lowercase", "compressWhitespace", "removeWhitespace", "replaceComments")


def _values(ev, var):
    sp = urlsplit(ev.get("uri") or "/")
    try:
        headers = {k.lower(): (v[0] if isinstance(v, list) and v else v) for k, v in json.loads(ev.get("headers") or "{}").items()}
    except ValueError:
        headers = {}
    body = ev.get("body") or ""
    if var in ("ARGS", "ARGS_NAMES"):
        pairs = parse_qsl(sp.query, keep_blank_values=True)
        if body:
            if body.lstrip().startswith("{"):
                try:
                    def walk(o, pre=""):
                        if isinstance(o, dict):
                            for k, v in o.items():
                                yield from walk(v, f"{pre}.{k}" if pre else k)
                        elif isinstance(o, list):
                            for i, v in enumerate(o):
                                yield from walk(v, f"{pre}.{i}")
                        else:
                            yield pre, str(o)
                    pairs += list(walk(json.loads(body), "json"))
                except ValueError:
                    pass
            else:
                pairs += parse_qsl(body, keep_blank_values=True)
        return [k for k, _ in pairs] if var == "ARGS_NAMES" else [v for _, v in pairs]
    if var == "REQUEST_URI":
        return [ev.get("uri") or ""]
    if var == "REQUEST_FILENAME":
        return [unquote_plus(sp.path)]
    if var == "REQUEST_BODY":
        return [body] if body else []
    if var == "REQUEST_METHOD":
        return [ev.get("method") or ""]
    if var.startswith("REQUEST_HEADERS:"):
        v = headers.get(var.split(":", 1)[1].lower())
        return [v] if v else []
    if var == "REQUEST_COOKIES":
        c = headers.get("cookie", "")
        return [p.split("=", 1)[-1].strip() for p in c.split(";") if p.strip()] if c else []
    if var == "REMOTE_ADDR":
        return [ev.get("ip") or ""]
    return []


def _transform(v, transforms):
    for t in transforms:
        if t == "urlDecodeUni":
            v = re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), v)
            v = unquote_plus(v)
        elif t == "htmlEntityDecode":
            v = html.unescape(v)
        elif t == "lowercase":
            v = v.lower()
        elif t == "compressWhitespace":
            v = re.sub(r"\s+", " ", v)
        elif t == "removeWhitespace":
            v = re.sub(r"\s+", "", v)
        elif t == "replaceComments":
            v = re.sub(r"/\*.*?(\*/|$)", " ", v, flags=re.S)
    return v


def _match(op, arg, v):
    if op == "rx":
        return re.search(arg, v) is not None
    if op == "contains":
        return arg in v
    if op == "streq":
        return v == arg
    if op == "beginsWith":
        return v.startswith(arg)
    if op == "endsWith":
        return v.endswith(arg)
    if op == "pm":
        return any(p and p.lower() in v.lower() for p in arg.split())
    if op == "ipMatch":
        try:
            ip = ipaddress.ip_address(v)
            return any(ip in ipaddress.ip_network(n.strip(), strict=False) for n in arg.split(",") if n.strip())
        except ValueError:
            return False
    return False


def validate(conds, transforms):
    if not conds or len(conds) > 5:
        raise ValueError("between 1 and 5 conditions are required")
    for c in conds:
        if c.get("variable") not in VARIABLES:
            raise ValueError(f"unknown variable {c.get('variable')}")
        if c.get("operator") not in OPERATORS:
            raise ValueError(f"unknown operator {c.get('operator')}")
        val = str(c.get("value", ""))
        if not val or len(val) > 500 or '"' in val or "\n" in val:
            raise ValueError("values must be 1-500 characters with no double quotes or line breaks")
        if c["operator"] == "rx":
            if re.search(r"\(\?[=!<]|\\[1-9]", val):
                raise ValueError("Coraza uses RE2 regular expressions: lookarounds and backreferences are not supported")
            re.compile(val)
        if c["operator"] == "ipMatch":
            for n in val.split(","):
                ipaddress.ip_network(n.strip(), strict=False)
    for t in transforms:
        if t not in TRANSFORMS:
            raise ValueError(f"unknown transformation {t}")


def evaluate(ev, conds, transforms):
    """All conditions must match (AND, like a SecLang chain). Returns the first matched value or None."""
    first = None
    for c in conds:
        tf = [] if c["variable"] in ("REMOTE_ADDR",) else transforms
        hit = None
        for v in _values(ev, c["variable"]):
            tv = _transform(str(v), tf)
            if _match(c["operator"], c["value"], tv):
                hit = tv
                break
        ok = hit is not None
        if c.get("negate"):
            ok = not ok
        if not ok:
            return None
        first = first if first is not None else (hit if hit is not None else "(negated)")
    return first
