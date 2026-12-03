"""
No clickable links from investigation data. Domain names, certificate names and subjects, WHOIS fields, page titles and
DNS records are written by whoever registered or built them, often an attacker, and Streamlit's Markdown turns
`www.example.org`, `https://…` and e-mail addresses into links on its own (GitHub autolinks), and `[text](url)` into a
link anywhere. An analyst must never be one click away from a malicious site.

install() wraps the Streamlit calls that draw Markdown (markdown, caption, title, header, subheader, info, warning,
error, success and their `help` tooltips). Before drawing:
- every URL-like token outside a code span becomes a code span (`www.example.org`: same text, can be copied, not a
  link);
- `[text](url)` stays a link only when it points inside the app (a relative link: the documentation pages) or to
  DomainTools' own documentation (TRUSTED_HOSTS); any other is escaped and shows as text.
Raw HTML blocks (unsafe_allow_html=True whose body starts with a tag) are left alone: their text is escaped and
Markdown does not autolink it; in a mixed body the tags are kept and only the text around them is guarded.

App-written Markdown that links out on purpose (the documentation guides) is drawn inside `with trusted():`.
Tables, select boxes, charts and st.html show plain text and need nothing.
"""
import contextlib
import re
import threading
from urllib.parse import urlsplit

import streamlit as st
from streamlit.delta_generator import DeltaGenerator

TRUSTED_HOSTS = ("domaintools.com",)   # and their subdomains (docs.domaintools.com)
METHODS = ("markdown", "caption", "title", "header", "subheader", "info", "warning", "error", "success")

# what GitHub-flavoured Markdown links on its own: www., http(s)://, ftp://, mailto:, e-mail addresses
_LINKISH = re.compile(
    r"(?i)(?:\b(?:https?://|ftp://|mailto:|www\.)[^\s`<>]*[^\s`<>.,;:!?'\")\]*_~]"
    r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)+)")
_MD_LINK = re.compile(r"(!?\[[^\]\n]*\])\(([^)\s]*)\)")
_CODE = re.compile(r"(`+)(.+?)\1", re.DOTALL)
_TAG = re.compile(r"<[^<>\n]+>")
_INSTALLED = "_dt_nolinks"
_local = threading.local()


@contextlib.contextmanager
def trusted():
    """Markdown drawn inside is app-written (the documentation): its links are kept as they are."""
    depth = getattr(_local, "trusted", 0)
    _local.trusted = depth + 1
    try:
        yield
    finally:
        _local.trusted = depth


def _allowed(url):
    """A link inside the app (relative) or to DomainTools' own documentation."""
    if url.startswith(("/", "#", "?")):
        return True
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    return parts.scheme == "https" and any(host == h or host.endswith("." + h) for h in TRUSTED_HOSTS)


def _plain(text):
    kept = []

    def keep(match):                     # an allowed [text](url): set aside so the URL is not wrapped below
        if _allowed(match.group(2)):
            kept.append(match.group(0))
            return f"\x00{len(kept) - 1}\x00"
        return f"{match.group(1)}\\({match.group(2)})"
    text = _MD_LINK.sub(keep, text)
    text = text.replace("](", "]\\(")    # any other [text](url) stays text
    text = _LINKISH.sub(lambda m: f"`{m.group(0)}`", text)
    return re.sub(r"\x00(\d+)\x00", lambda m: kept[int(m.group(1))], text)


def no_links(text, html=False):
    """
    `text` with nothing Markdown would turn into a link, except links inside the app or to DomainTools'
    documentation. Code spans (already plain) are kept; with `html`, so are the tags.
    """
    if not isinstance(text, str) or not text:
        return text
    keep = re.compile(f"{_CODE.pattern}|{_TAG.pattern}", re.DOTALL) if html else _CODE
    out, last = [], 0
    for match in keep.finditer(text):
        out.append(_plain(text[last:match.start()]))
        out.append(match.group(0))
        last = match.end()
    out.append(_plain(text[last:]))
    return "".join(out)


def _guard(body, html):
    if getattr(_local, "trusted", 0) or not isinstance(body, str):
        return body
    if html and body.lstrip().startswith("<"):         # an HTML block: escaped text, not autolinked
        return body
    return no_links(body, html=html)


def _wrap(method):
    def drawn(self, body="", *args, **kwargs):
        body = _guard(body, bool(kwargs.get("unsafe_allow_html")))
        if isinstance(kwargs.get("help"), str):
            kwargs["help"] = _guard(kwargs["help"], False)
        return method(self, body, *args, **kwargs)
    drawn.__wrapped__ = method
    drawn.__name__, drawn.__doc__ = method.__name__, method.__doc__
    return drawn


def install():
    """Once per process: the Markdown calls of every container (st.*, st.sidebar, columns, tabs, …) draw no links."""
    if getattr(DeltaGenerator, _INSTALLED, False):
        return
    for name in METHODS:
        method = getattr(DeltaGenerator, name, None)
        if method is not None:
            setattr(DeltaGenerator, name, _wrap(method))
    main = st._main                                       # st.markdown etc. were bound before the patch
    for name in METHODS:
        if hasattr(main, name):
            setattr(st, name, getattr(main, name))
    setattr(DeltaGenerator, _INSTALLED, True)
