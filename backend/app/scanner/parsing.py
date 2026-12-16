"""HTML parsing with the standard library only (html.parser + regex)."""
from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin

from .common import Form, Page, Resp


class _PageParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base = base_url
        self.links: list[str] = []
        self.forms: list[Form] = []
        self.scripts: list[dict] = []
        self.stylesheets: list[dict] = []
        self.inline_scripts: list[str] = []
        self.comments: list[str] = []
        self.meta: dict[str, str] = {}
        self.title = ""
        self._form: Form | None = None
        self._select: dict | None = None
        self._script_buf: list[str] | None = None
        self._in_title = False

    def _abs(self, value: str | None) -> str | None:
        if not value:
            return None
        value = value.strip()
        if value.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            return None
        return urldefrag(urljoin(self.base, value))[0]

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = urljoin(self.base, a["href"])
        elif tag in ("a", "area"):
            link = self._abs(a.get("href"))
            if link:
                self.links.append(link)
        elif tag in ("iframe", "frame"):
            link = self._abs(a.get("src"))
            if link:
                self.links.append(link)
        elif tag == "link":
            href = self._abs(a.get("href"))
            if href and "stylesheet" in a.get("rel", "").lower():
                self.stylesheets.append({"href": href, "integrity": a.get("integrity", ""),
                                         "crossorigin": a.get("crossorigin", "")})
        elif tag == "script":
            src = self._abs(a.get("src"))
            if src:
                self.scripts.append({"src": src, "integrity": a.get("integrity", ""),
                                     "crossorigin": a.get("crossorigin", "")})
            else:
                self._script_buf = []
        elif tag == "form":
            action = self._abs(a.get("action")) or self.base
            self._form = Form(action=action, method=(a.get("method") or "get").lower(),
                              inputs=[], id=a.get("id", ""), enctype=a.get("enctype", ""))
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            self._form.inputs.append({"name": a.get("name", ""), "type": (a.get("type") or "text").lower(),
                                      "value": a.get("value", ""), "autocomplete": a.get("autocomplete", "")})
        elif tag == "textarea" and self._form is not None:
            self._form.inputs.append({"name": a.get("name", ""), "type": "textarea", "value": "", "autocomplete": ""})
        elif tag == "select" and self._form is not None:
            self._select = {"name": a.get("name", ""), "type": "select", "value": "", "autocomplete": ""}
            self._form.inputs.append(self._select)
        elif tag == "option" and self._select is not None and not self._select["value"]:
            self._select["value"] = a.get("value", "")
        elif tag == "meta":
            key = (a.get("name") or a.get("http-equiv") or "").lower()
            if key:
                self.meta[key] = a.get("content", "")
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "select":
            self._select = None
        elif tag == "script" and self._script_buf is not None:
            text = "".join(self._script_buf).strip()
            if text:
                self.inline_scripts.append(text)
            self._script_buf = None
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._script_buf is not None:
            self._script_buf.append(data)
        elif self._in_title and len(self.title) < 200:
            self.title += data

    def handle_comment(self, data):
        self.comments.append(data)


def parse_page(resp: Resp, depth: int) -> Page:
    page = Page(url=resp.url, status=resp.status, depth=depth, resp=resp)
    if not resp.text or not (resp.is_html or "xml" in resp.content_type):
        return page
    parser = _PageParser(resp.url)
    try:
        parser.feed(resp.text)
        parser.close()
    except Exception:  # noqa: BLE001 - malformed HTML must never abort a scan
        pass
    page.links = list(dict.fromkeys(parser.links))
    page.forms = parser.forms
    page.scripts = parser.scripts
    page.stylesheets = parser.stylesheets
    page.inline_scripts = parser.inline_scripts
    page.comments = parser.comments
    page.meta = parser.meta
    page.title = parser.title.strip()
    return page
