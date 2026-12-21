"""Request normalisation and feature extraction.

Attackers hide payloads behind encodings (URL, double URL, HTML entities, %uXXXX), case changes and
SQL comments. We decode in layers, remember how many layers there were (itself a signal), and
extract hashed character n-grams and tokens from the decoded text. Hashing keeps the model a fixed
size and lets it generalise to obfuscated variants it never saw verbatim.
"""

import html
import re
import zlib
from urllib.parse import unquote_plus, urlsplit

DIM_BITS = 18
MASK = (1 << DIM_BITS) - 1
MAX_TEXT = 1500

_UNI = re.compile(r"%u([0-9a-fA-F]{4})")
_HEXESC = re.compile(r"\\x([0-9a-fA-F]{2})")
_SQLCOMMENT = re.compile(r"/\*.*?\*/", re.S)
_MYSQL_VERSIONED = re.compile(r"/\*!\d*(.*?)\*/", re.S)
_WS = re.compile(r"\s+")
_DIGITS = re.compile(r"\d+")
_TOKENS = re.compile(r"[a-z_]{2,}|[^\w\s]{1,3}")


def decode_layers(s, max_layers=4):
    """Return successive decodings of s until it stops changing."""
    layers = [s]
    cur = s
    for _ in range(max_layers):
        nxt = _UNI.sub(lambda m: chr(int(m.group(1), 16)), cur)
        nxt = _HEXESC.sub(lambda m: chr(int(m.group(1), 16)), nxt)
        try:
            nxt = unquote_plus(nxt)
        except Exception:
            pass
        nxt = html.unescape(nxt)
        if nxt == cur:
            break
        layers.append(nxt)
        cur = nxt
    return layers


def normalize(s):
    layers = decode_layers(s)
    t = layers[-1].lower()
    t = _MYSQL_VERSIONED.sub(r" \1 ", t)   # /*!50000union*/ is executed by MySQL: keep its content
    t = _SQLCOMMENT.sub(" ", t)
    t = t.replace("\x00", " <nul> ")
    t = _WS.sub(" ", t).strip()
    return t, len(layers) - 1


def request_parts(method, uri, headers=None, body=""):
    """Split a request into the text the model inspects."""
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    sp = urlsplit(uri or "/")
    cookie = headers.get("cookie", "")
    cookie_vals = " ".join(p.split("=", 1)[-1] for p in cookie.split(";")) if cookie else ""
    payload = " ".join(x for x in (sp.path, sp.query.replace("&", " "), (body or "")[:4000], cookie_vals,
                                   headers.get("referer", ""), headers.get("x-forwarded-host", "")) if x)
    return {
        "method": (method or "GET").upper(),
        "payload": payload,
        "ua": headers.get("user-agent", ""),
    }


def _h(s):
    return zlib.crc32(s.encode("utf-8", "surrogatepass")) & MASK


def _bucket(v, edges):
    for i, e in enumerate(edges):
        if v <= e:
            return i
    return len(edges)


def extract(method, uri, headers=None, body="", with_names=False):
    """Return (feature index set, normalised text, optional {index: human-readable name})."""
    parts = request_parts(method, uri, headers, body)
    text, layers = normalize(parts["payload"])
    text = text[:MAX_TEXT]
    ua, _ = normalize(parts["ua"])
    names = {} if with_names else None
    feats = set()

    def add(name):
        i = _h(name)
        feats.add(i)
        if names is not None and i not in names:
            names[i] = name

    gen = _DIGITS.sub("0", text)
    padded = f" {gen} "
    for n in (3, 4, 5):
        for i in range(len(padded) - n + 1):
            add("c" + padded[i:i + n])
    toks = _TOKENS.findall(gen)
    for t in toks:
        add("t:" + t)
    for a, b in zip(toks, toks[1:]):
        add("b:" + a + " " + b)
    for t in _TOKENS.findall(_DIGITS.sub("0", ua))[:40]:
        add("ua:" + t)
    if "${" in ua or "<" in ua or "'" in ua:
        for n in (3, 4):
            for i in range(len(ua) - n + 1):
                add("c" + ua[i:i + n])
    special = sum(1 for ch in text if not ch.isalnum() and ch not in " /._-")
    add(f"m:len{_bucket(len(text), (8, 20, 40, 80, 160, 320, 640))}")
    add(f"m:spec{_bucket(special / max(1, len(text)), (0.02, 0.05, 0.1, 0.2, 0.35))}")
    add(f"m:layers{min(layers, 3)}")
    add(f"m:method:{parts['method']}")
    add("m:bias")
    return feats, text, names
