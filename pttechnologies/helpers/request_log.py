"""
Technical log of the HTTP communication of a pttechnologies run.

Every request is recorded under the test that sent it, so ``results.log``
in the JSON output shows, test by test, what was sent to the target and
what came back. Results are not part of the log; they are in ``nodes``
and ``vulnerabilities``. Besides requests, a test may add a note that
explains a decision (e.g. why a 200 response was ignored).

A test also marks the evidence behind each vulnerability code it reports
(``add_poc``): the responses that prove the finding, logged exactly as in
the log, plus a line saying what in them proves it. That becomes the
``poc`` of the vulnerability in the JSON output.

The test a request belongs to is kept per thread. Threads started by a
test itself must be wrapped with ``propagate`` to stay attributed.
"""

import threading
import time
import weakref
from datetime import datetime
from urllib.parse import urlsplit

INITIAL_SECTION = "Initial requests"
OTHER_SECTION = "Other requests"
LOGGED_HEADERS = ("Server", "Location")
MAX_URL_LENGTH = 120
MAX_HEADER_VALUE_LENGTH = 60
MAX_POC_LINE_LENGTH = 300
MAX_COLUMN_WIDTH = 80


class RequestLog:
    """Thread-safe collector of requests and notes grouped by test."""

    def __init__(self):
        self._lock = threading.Lock()
        self._local = threading.local()
        self._sections = {}
        self._default_headers = {}
        self._response_lines = {}
        self._pocs = {}

    def reset(self) -> None:
        """Forget everything recorded so far."""
        with self._lock:
            self._sections = {}
            self._response_lines = {}
            self._pocs = {}
        self._local.section = None

    def set_default_headers(self, headers: dict | None) -> None:
        """Headers sent with every request; only headers that differ from them are logged."""
        self._default_headers = {k.lower(): v for k, v in (headers or {}).items()}

    def start_section(self, key: str, title: str | None = None) -> None:
        """Attribute requests of the current thread to the test ``key``."""
        self._ensure_section(key, title or key)
        self._local.section = key

    def end_section(self) -> None:
        """Stop attributing requests of the current thread to a test."""
        self._local.section = None

    def current_section(self) -> str | None:
        return getattr(self._local, "section", None)

    def propagate(self, func):
        """Wrap ``func`` so that it runs in the test section of the calling thread."""
        section = self.current_section()

        def wrapper(*args, **kwargs):
            previous = self.current_section()
            self._local.section = section
            try:
                return func(*args, **kwargs)
            finally:
                self._local.section = previous

        return wrapper

    def note(self, text: str) -> None:
        """Add an explanatory line to the current test."""
        self._append({"kind": "note", "text": text})

    def add_poc(self, vuln_code: str, response=None, lines=(), responses=()) -> None:
        """
        Mark evidence for ``vuln_code`` found by the current test.

        ``response`` is a response the test received (it appears in the poc
        exactly as in the log), ``lines`` say what in it proves the finding,
        e.g. the matching header or the matched pattern. ``responses`` is
        for tests where the pattern of several responses is the proof.
        """
        evidence = [self.describe(r) for r in (*responses, response) if r is not None]
        evidence.extend(self._shorten(" ".join(str(line).split()), MAX_POC_LINE_LENGTH) for line in lines if line)
        if not vuln_code or not evidence:
            return
        key = self.current_section() or OTHER_SECTION
        with self._lock:
            title = self._sections[key]["title"] if key in self._sections else key
            blocks = self._pocs.setdefault(vuln_code, {})
            block = blocks.setdefault(title, [])
            for line in evidence:
                if line not in block:
                    block.append(line)

    def get_poc(self, vuln_code: str) -> str:
        """Evidence for ``vuln_code``, CRLF separated; empty when no test marked any."""
        with self._lock:
            blocks = {title: list(lines) for title, lines in self._pocs.get(vuln_code, {}).items()}
        if len(blocks) == 1:
            return "\r\n".join(next(iter(blocks.values())))
        lines = []
        for title, block in blocks.items():
            lines.append(f"{title}:")
            lines.extend(f"  {line}" for line in block)
        return "\r\n".join(lines)

    def describe(self, response) -> str:
        """The response as it was logged ('GET url  -> 200  text/html  …'), or a fresh line if it was not."""
        with self._lock:
            stored = self._response_lines.get(id(response))
        if stored and stored[0]() is response:
            return stored[1]
        url = getattr(response, "url", "") or ""
        if hasattr(response, "status_code"):
            details = self._format_details(getattr(response, "headers", {}), self._content_length(response))
            return f"GET {self._shorten(url)}  -> {response.status_code}  " + "  ".join(details)
        details = self._format_details(getattr(response, "headers", {}), self._content_length(response))
        return f"RAW GET {self._shorten(url)}  -> {getattr(response, 'status', '?')}  " + "  ".join(details)

    def record_response(self, method: str, url: str, response=None, headers: dict | None = None, error: Exception | None = None) -> None:
        """Record a request sent through ``requests`` and its response (or error)."""
        request = self._format_request(method, url, headers)
        if response is None:
            self._append({"kind": "request", "request": request, "response": self._format_error(error)})
            return
        chain = [str(r.status_code) for r in getattr(response, "history", None) or []]
        chain.append(str(response.status_code))
        details = self._format_details(response.headers, self._content_length(response))
        if getattr(response, "history", None) and response.url != url:
            details.append(f"final URL: {self._shorten(response.url)}")
        entry = {"kind": "request", "request": request, "response": "  ".join([" -> ".join(chain)] + details)}
        self._append(entry)
        self._remember(response, entry)

    def record_raw(self, url: str, method: str = "GET", request_line: str | None = None, status=None, headers: dict | None = None, body_length: int | None = None, sent_headers: dict | None = None, error: Exception | None = None, response=None) -> None:
        """
        Record a raw (hand-crafted) request and its response (or error).

        A custom request line is logged verbatim next to the target origin,
        otherwise the request is logged like any other, prefixed with RAW.
        """
        if request_line:
            request = f"RAW {_origin_of(url)} \"{request_line}\""
        else:
            request = "RAW " + self._format_request(method, url, None)
        extra = self._extra_headers(sent_headers)
        if extra:
            request += f"  {extra}"
        if status is None:
            self._append({"kind": "request", "request": request, "response": self._format_error(error)})
            return
        details = self._format_details(headers or {}, body_length)
        entry = {"kind": "request", "request": request, "response": "  ".join([str(status)] + details)}
        self._append(entry)
        if response is not None:
            self._remember(response, entry)

    def record_socket(self, raw_request: bytes, url: str, response: dict | None = None, error: Exception | None = None) -> None:
        """Record bytes sent over a plain socket in full, escaped so that control characters stay visible."""
        text = repr(raw_request.decode("utf-8", errors="replace").rstrip("\r\n"))[1:-1]
        if not response or not response.get("status"):
            self.record_raw(url, request_line=text, error=error)
        else:
            self.record_raw(
                url, request_line=text,
                status=response["status"],
                headers=response.get("headers"),
                body_length=len((response.get("body") or "").encode("utf-8", errors="replace")),
            )

    def render(self) -> str:
        """Return the whole log, sections ordered by start time, lines joined by CRLF."""
        with self._lock:
            sections = sorted(self._sections.values(), key=lambda s: s["started"])
            sections = [dict(s, entries=list(s["entries"])) for s in sections]

        lines = []
        for section in sections:
            if lines:
                lines.append("")
            stamp = datetime.fromtimestamp(section["started"]).strftime("%Y-%m-%d %H:%M:%S")
            lines.append(f"[{stamp}] {section['title']}")
            if not section["entries"]:
                lines.append("  no requests sent")
                continue
            requests = [e["request"] for e in section["entries"] if e["kind"] == "request"]
            width = max((len(r) for r in requests if len(r) <= MAX_COLUMN_WIDTH), default=0)
            for entry in section["entries"]:
                if entry["kind"] == "note":
                    lines.append(f"  {entry['text']}")
                else:
                    lines.append(f"  {entry['request']:<{width}}  -> {entry['response']}")
        return "\r\n".join(lines)

    def _remember(self, response, entry: dict) -> None:
        """Keep the logged line of ``response`` so that a poc can quote it."""
        try:
            ref = weakref.ref(response)
        except TypeError:
            return
        with self._lock:
            self._response_lines[id(response)] = (ref, f"{entry['request']}  -> {entry['response']}")

    def _ensure_section(self, key: str, title: str) -> None:
        with self._lock:
            if key not in self._sections:
                self._sections[key] = {"title": title, "started": time.time(), "entries": []}

    def _append(self, entry: dict) -> None:
        key = self.current_section() or OTHER_SECTION
        self._ensure_section(key, key)
        with self._lock:
            self._sections[key]["entries"].append(entry)

    def _format_request(self, method: str, url: str, headers: dict | None) -> str:
        request = f"{(method or 'GET').upper()} {self._shorten(url)}"
        extra = self._extra_headers(headers)
        return f"{request}  {extra}" if extra else request

    def _extra_headers(self, headers: dict | None) -> str:
        """Headers that differ from the defaults, e.g. 'Host: %'."""
        extra = [
            f"{name}: {self._shorten(str(value), MAX_HEADER_VALUE_LENGTH)}"
            for name, value in (headers or {}).items()
            if self._default_headers.get(str(name).lower()) != value
        ]
        return "(" + ", ".join(extra) + ")" if extra else ""

    @staticmethod
    def _format_details(headers, body_length: int | None) -> list[str]:
        lowered = {str(k).lower(): v for k, v in dict(headers or {}).items()}
        content_type = (lowered.get("content-type") or "-").split(";")[0].strip() or "-"
        details = [content_type, f"{body_length if body_length is not None else '?'} B"]
        for name in LOGGED_HEADERS:
            value = lowered.get(name.lower())
            if value:
                details.append(f"{name}: {RequestLog._shorten(str(value))}")
        return details

    @staticmethod
    def _content_length(response) -> int | None:
        try:
            return len(response.content)
        except Exception:
            return None

    @staticmethod
    def _format_error(error: Exception | None) -> str:
        if error is None:
            return "no response"
        message = str(error).splitlines()[0] if str(error) else ""
        return f"no response ({type(error).__name__}{': ' + message if message else ''})"

    @staticmethod
    def _shorten(text: str, limit: int = MAX_URL_LENGTH) -> str:
        if len(text) <= limit:
            return text
        return f"{text[:limit - 20]}... ({len(text)} chars)"


request_log = RequestLog()


def attach_to_http_client(http_client) -> None:
    """
    Record every request sent through ``http_client``.

    HttpClient is a singleton shared by all tests, so wrapping its methods
    on the instance covers every request made through it.
    """
    send_request = http_client.send_request
    send_raw_request = http_client.send_raw_request

    def logged_send_request(url, method="GET", *args, **kwargs):
        try:
            response = send_request(url, method, *args, **kwargs)
        except Exception as error:
            request_log.record_response(method, url, headers=kwargs.get("headers"), error=error)
            raise
        request_log.record_response(method, url, response, headers=kwargs.get("headers"))
        return response

    def logged_send_raw_request(url, method="GET", *args, **kwargs):
        request_line = kwargs.get("custom_request_line")
        try:
            response = send_raw_request(url, method, *args, **kwargs)
        except Exception as error:
            request_log.record_raw(url, method, request_line, sent_headers=kwargs.get("headers"), error=error)
            raise
        if response is None:
            request_log.record_raw(url, method, request_line, sent_headers=kwargs.get("headers"))
        else:
            request_log.record_raw(
                url, method, request_line,
                status=getattr(response, "status", None),
                headers=getattr(response, "headers", None),
                body_length=RequestLog._content_length(response),
                sent_headers=kwargs.get("headers"),
                response=response,
            )
        return response

    http_client.send_request = logged_send_request
    http_client.send_raw_request = logged_send_raw_request


def _origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"
