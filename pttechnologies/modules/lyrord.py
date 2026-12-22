"""
LYRORD - Layer Order Detection

Determines the order of server technologies in a multi-layer architecture
(PROXY -> WAF -> WEBSERVER) when other modules have reported conflicting
detections at 100 % -- e.g. both Apache and Nginx, or both Windows and Linux.

A conflict like "Apache and Nginx" has two possible explanations:

  1. Both are really there, one in front of the other (Nginx -> Apache).
  2. One of them is a false positive from some other test.

LYRORD never assumes (1). It reports only what the responses it sees prove,
using two independent kinds of evidence:

  * Split responses (proof of order). A request the front-facing server
    forwards untouched (e.g. GET /.ht<random>, a 5000-char URL) is answered
    by the backend with its own error page, while the front rewrites the
    Server header on the way out. A response whose Server header belongs to
    one conflicting technology and whose body is the other's default error
    page (bodies are recognised with the errpage.json patterns) shows
    directly which one is in front. The stored responses other modules
    already fetched (homepage, 404, long URL, favicon) are checked first,
    so this usually costs only a couple of extra requests.

  * Discriminating probes (presence of the front). Malformed requests from
    lyrord_probes.json -- curated pairs plus mutations from Untangle's
    published behavior repository (Topcuoglu et al., NDSS 2024) -- are
    matched against per-server signatures with Jaccard similarity. A
    front-facing server rejects such requests itself, so these probes
    show which technology answers the client. They cannot see a backend:
    a technology that never matches is either hidden behind the front or
    not there at all, and LYRORD says exactly that instead of guessing.

Verdicts:
    confirmed     at least one split response proves the order
    probable      several technologies answered probes, no split response;
                  the one that answered most is assumed to be in front
    front_only    only one technology was ever seen; the rest are reported
                  as "behind it, or a false positive"
    inconclusive  no response could be attributed to any of them

Only confirmed and probable orders are written to result storage.

This module is not a regular threaded test: it reads conflicts from result
storage, so pttechnologies.py runs it via self._run_module_direct("lyrord")
after the threaded test pool has joined. Running `-ts lyrord` on its own has
no conflicts to work with and reports that nothing was found.

    LYRORD(args, ptjsonlib, helpers, http_client, responses).run()
"""

import re
import secrets
import socket
import ssl
from collections import Counter
from urllib.parse import urlparse

from helpers.result_storage import storage
from helpers.stored_responses import StoredResponses
from helpers.products import get_product_manager
from helpers.request_log import request_log
from ptlibs.ptprinthelper import ptprint


__TESTLABEL__ = "Layer Order Detection (PROXY -> WAF -> WEBSERVER)"

# Jaccard similarity threshold — responses scoring below this are discarded.
# 0.10 is a conservative default; raise it if noisy targets produce false matches.
SIMILARITY_THRESHOLD = 0.10

# Max body tokens to compare against a probe signature. Keeps token sets
# small so large HTML pages don't drown out the curated signature words.
MAX_BODY_TOKENS = 100

# product_id -> canonical server key used in probe JSON
PRODUCT_ID_TO_KEY = {
    6:   "windows",
    167: "linux",
    10:  "apache",
    11:  "nginx",
    12:  "iis",
    14:  "caddy",
    113: "haproxy",
    112: "varnish",
    114: "envoy",
    110: "cloudflare",
    111: "cloudfront",
    657: "akamai",
    # "squid" has no entry in products/*.json yet, so no other module can
    # currently report it into storage -- squid_vs_varnish has no way to
    # become a live conflict until either happens.
}

KEY_TO_PRODUCT_ID = {key: pid for pid, key in PRODUCT_ID_TO_KEY.items()}

# category_id -> detection group. Everything that isn't an OS is treated as
# a web/edge-layer technology (plain web servers, load balancers, CDNs/WAFs).
OS_CATEGORY_IDS = {1}                # Os
WS_CATEGORY_IDS = {2, 9, 10}         # Web Server, Load Balancer, CDN / WAF

GROUP_WEB = "Web server"
GROUP_OS  = "OS"

# Web servers that pin down the OS of their layer. Used to derive the OS
# order from a confirmed web server order (Nginx -> IIS means Windows is the
# backend, so a conflicting Linux must be in front).
OS_OF_SERVER = {
    "iis": "windows",
}

# Server header substring -> server key. Checked in order; a None key means
# "recognised, but not one of ours" (Apache-Coyote is Tomcat, not httpd).
SERVER_HEADER_KEYS = (
    ("apache-coyote", None),
    ("microsoft-iis", "iis"),
    ("apache",        "apache"),
    ("nginx",         "nginx"),
    ("caddy",         "caddy"),
    ("envoy",         "envoy"),
    ("cloudflare",    "cloudflare"),
    ("cloudfront",    "cloudfront"),
    ("akamaighost",   "akamai"),
    ("varnish",       "varnish"),
    ("haproxy",       "haproxy"),
    ("squid",         "squid"),
)

# Requests a front-facing proxy normally forwards to its backend untouched.
# "{rand}" is replaced with a fresh random token per run. /.ht* is the most
# useful one: Apache refuses it with its own 403 page wherever it sits.
PASSTHROUGH_PATHS = (
    "/.ht{rand}",
    "/{rand}.php",
)

# Stored responses (fetched earlier by the main tool) worth checking for a
# split before sending anything new: attribute name -> label in the output.
STORED_RESPONSES = (
    ("resp_hp",      "GET / (stored)"),
    ("resp_404",     "GET /<not-found> (stored)"),
    ("long_resp",    "GET /<5000-char URL> (stored)"),
    ("resp_favicon", "GET /favicon.ico (stored)"),
)

# Cosmetic overrides for server keys whose title-cased form isn't how the
# technology is normally written (most keys need no entry here).
DISPLAY_NAME_OVERRIDES = {
    "iis": "IIS",
    "haproxy": "HAProxy",
    "cloudfront": "CloudFront",
}

VERDICT_CONFIRMED    = "confirmed"
VERDICT_PROBABLE     = "probable"
VERDICT_FRONT_ONLY   = "front_only"
VERDICT_INCONCLUSIVE = "inconclusive"


def _name(key: str) -> str:
    return DISPLAY_NAME_OVERRIDES.get(key, key.title())


def _names(keys) -> str:
    return ", ".join(_name(k) for k in sorted(keys))


class LYRORD:
    """
    Determines the PROXY -> (WAF ->) WEBSERVER order of conflicting
    technologies from split responses and discriminating probes.
    """

    def __init__(
        self,
        args: object,
        ptjsonlib: object,
        helpers: object,
        http_client: object,
        responses: StoredResponses,
    ) -> None:
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.helpers = helpers
        self.http_client = http_client
        self.responses = responses
        self._probes = self._load_probes()
        self._errpage_patterns = self._load_errpage_patterns()
        self._base_url = args.url.rstrip("/")
        self._explanations = []

    def run(self) -> None:
        ptprint(__TESTLABEL__, "TITLE", not self.args.json, colortext=True)

        os_set, ws_set = self._collect_detected_from_storage()

        if not os_set and not ws_set:
            self._print("No OS or web server detections from other tests — nothing to order", "INFO")
            return

        if len(os_set) < 2 and len(ws_set) < 2:
            self._print(
                f"No conflicting detections ({_names(os_set | ws_set)}) — layer ordering not needed",
                "INFO",
            )
            return

        ws_verdict = None
        if len(ws_set) >= 2:
            ws_verdict = self._resolve_and_report(ws_set, GROUP_WEB)
        if len(os_set) >= 2:
            self._resolve_and_report(os_set, GROUP_OS, ws_verdict=ws_verdict)

    def _collect_detected_from_storage(self) -> tuple[set, set]:
        """
        Read result storage populated by other modules (OSCS, OSLPT1, WSHT,
        WSRHO, HDRVAL, ...) and return sets of detected OS/webserver keys.
        """
        pm = get_product_manager()
        os_keys = set()
        ws_keys = set()

        for record in storage.get_all_records():
            pid = record.get("product_id")
            if pid and pid in PRODUCT_ID_TO_KEY:
                key = PRODUCT_ID_TO_KEY[pid]
                product = pm.get_product_by_id(pid)
                cat_id  = product.get("category_id") if product else None
                if cat_id in OS_CATEGORY_IDS:
                    os_keys.add(key)
                elif cat_id in WS_CATEGORY_IDS:
                    ws_keys.add(key)

        return os_keys, ws_keys

    def _resolve_and_report(self, server_set: set[str], group: str, ws_verdict: dict | None = None) -> dict:
        self._print(f"{group} conflict: {_names(server_set)}", "WARNING")

        observations = []

        # Split responses only make sense for web/edge layers: an OS has no
        # Server header or error page of its own.
        if group == GROUP_WEB:
            observations += self._stored_observations(server_set)
            observations += self._passthrough_observations(server_set)

        pair_keys = self._find_relevant_pairs(server_set)
        for pair_key in pair_keys:
            for probe in self._probes.get(pair_key, []):
                resp = self._send_probe(probe)
                if resp is None:
                    continue
                match = self._match_response(resp, probe)
                observations.append(self._observe(
                    probe.get("id", pair_key), resp, server_set,
                    match=match if match in server_set else None,
                    is_probe=True,
                ))

        verdict = self._decide(server_set, observations)
        if group == GROUP_WEB and not verdict["splits"]:
            observations += self._backend_reach_observations(server_set, set(pair_keys))
            verdict = self._decide(server_set, observations)
        if group == GROUP_OS:
            verdict = self._derive_os_order(verdict, ws_verdict)
        self._report(verdict, group)
        return verdict

    @staticmethod
    def _derive_os_order(os_verdict: dict, ws_verdict: dict | None) -> dict:
        """
        Upgrade an OS verdict to confirmed when a confirmed web server order
        places an OS-specific server (IIS -> Windows) at the front or back.
        The other OS of a two-way conflict then takes the opposite side.
        """
        os_set = os_verdict["server_set"]
        if not ws_verdict or ws_verdict["status"] != VERDICT_CONFIRMED or len(os_set) != 2:
            return os_verdict
        stack = ws_verdict["stack"]
        for i, server in enumerate(stack):
            os_key = OS_OF_SERVER.get(server)
            if os_key not in os_set or i not in (0, len(stack) - 1):
                continue
            other = next(iter(os_set - {os_key}))
            order = [os_key, other] if i == 0 else [other, os_key]
            return {
                **os_verdict,
                "status": VERDICT_CONFIRMED,
                "stack": order,
                "unseen": [],
                "derived_from": (server, "PROXY" if i == 0 else "WEBSERVER"),
            }
        return os_verdict

    def _backend_reach_observations(self, server_set: set[str], already_sent: set[str]) -> list[dict]:
        """
        Try to get a response from a backend the front is hiding, using the
        remaining probes of every pair that mentions a conflicting
        technology. Many Untangle mutations are accepted and forwarded by
        one server but rejected by another -- e.g. a control character in a
        header value (APCA_003: "status-platform-403: 1\\x173") passes
        through Nginx but Apache answers with its own 400 page. Live on
        www.vut.cz 8 of the Apache mutations reached Apache this way.

        These are only used to look for a split response, never counted as
        "who answers" hits: their signatures were tuned against other
        technologies. Stops at the first split.
        """
        observations = []
        for pair_key, probes in self._probes.items():
            if pair_key in already_sent or not set(pair_key.split("_vs_")) & server_set:
                continue
            for probe in probes:
                resp = self._send_probe(probe)
                if resp is None:
                    continue
                o = self._observe(probe.get("id", pair_key), resp, server_set)
                observations.append(o)
                if o["split"]:
                    return observations
        return observations

    def _stored_observations(self, server_set: set[str]) -> list[dict]:
        observations = []
        for attr, label in STORED_RESPONSES:
            resp = self._normalise_stored(getattr(self.responses, attr, None))
            if resp is not None:
                observations.append(self._observe(label, resp, server_set))
        return observations

    def _passthrough_observations(self, server_set: set[str]) -> list[dict]:
        observations = []
        for template in PASSTHROUGH_PATHS:
            path = template.format(rand=secrets.token_hex(4))
            resp = self._send_probe({"request": {"method": "GET", "path": path}})
            if resp is not None:
                observations.append(self._observe(f"GET {path}", resp, server_set))
        return observations

    def _observe(
        self,
        label: str,
        resp: dict,
        server_set: set[str],
        match: str | None = None,
        is_probe: bool = False,
    ) -> dict:
        """
        Attribute one response. A split is recorded when the Server header
        names one conflicting technology and the body is another one's
        default error page: the header was set by the front on the way out,
        the body was produced by the backend it forwarded to.
        """
        headers    = resp.get("headers") or {}
        header_raw = next((str(v) for k, v in headers.items() if str(k).lower() == "server"), None)
        header_key = self._server_from_header(headers)
        body_key   = self._server_from_body(resp.get("body") or "")
        split = (
            header_key in server_set
            and body_key in server_set
            and header_key != body_key
        )
        return {
            "label":      label,
            "status":     resp.get("status", 0),
            "header_raw": header_raw,
            "header_key": header_key,
            "body_key":   body_key,
            "match":      match,
            "is_probe":   is_probe,
            "split":      (header_key, body_key) if split else None,
        }

    @staticmethod
    def _decide(server_set: set[str], observations: list[dict]) -> dict:
        """
        Turn observations into a verdict. Pure function, no I/O.

        A technology counts as "seen" only if a split response or a
        discriminating probe attributed something to it. A Server header on
        its own is not enough, since some proxies pass the backend's header
        through unchanged.
        """
        probe_obs = [o for o in observations if o["is_probe"]]
        hits      = Counter(o["match"] for o in probe_obs if o["match"])
        splits    = [o for o in observations if o["split"]]

        score = Counter()
        for o in splits:
            front, back = o["split"]
            score[front] += 1
            score[back]  -= 1
        in_split = {k for o in splits for k in o["split"]}

        seen   = {k for k in server_set if k in in_split or hits[k] > 0}
        stack  = sorted(seen, key=lambda k: (-score[k], -hits[k], k))
        unseen = sorted(server_set - seen)

        if splits:
            status = VERDICT_CONFIRMED
        elif not seen:
            status = VERDICT_INCONCLUSIVE
        elif len(seen) == 1:
            status = VERDICT_FRONT_ONLY
        else:
            status = VERDICT_PROBABLE

        return {
            "status":       status,
            "stack":        stack,
            "unseen":       unseen,
            "hits":         hits,
            "answered":     len(probe_obs),
            "splits":       splits,
            "observations": observations,
            "server_set":   server_set,
        }

    def _find_relevant_pairs(self, server_set: set[str]) -> list[str]:
        """
        Return the probe pair keys that cover the servers in server_set.

        Pairs whose BOTH members are in server_set (e.g. apache_vs_nginx for
        {"apache", "nginx"}) are the direct discriminators for this conflict:
        their probes were curated/fuzzed specifically to separate those two
        technologies. A pair like apache_vs_haproxy only shares one member
        with a 2-way apache/nginx conflict, and its "apache" signature was
        tuned to stand out against HAProxy, not against nginx -- matching on
        that weaker, tangential signal is how unrelated technologies used to
        pick up spurious hits. Such partially-relevant pairs are only used
        as a fallback, and only for server_set members no full pair covers.
        """
        full: list[str] = []
        partial: list[str] = []
        for pair_key in self._probes:
            pair_members = set(pair_key.split("_vs_"))
            if not pair_members.intersection(server_set):
                continue
            if pair_members.issubset(server_set):
                full.append(pair_key)
            else:
                partial.append(pair_key)

        if not full:
            return partial

        covered = set().union(*(set(pk.split("_vs_")) for pk in full))
        uncovered = server_set - covered
        if not uncovered:
            return full

        extra = [pk for pk in partial if set(pk.split("_vs_")).intersection(uncovered)]
        return full + extra

    @staticmethod
    def _server_from_header(headers: dict) -> str | None:
        value = ""
        for k, v in headers.items():
            if str(k).lower() == "server":
                value = str(v).lower()
                break
        for needle, key in SERVER_HEADER_KEYS:
            if needle in value:
                return key
        return None

    def _server_from_body(self, body: str) -> str | None:
        """Return the server key whose default error page this body is, if exactly one matches."""
        if not body:
            return None
        found = {key for regex, key in self._errpage_patterns if regex.search(body)}
        return found.pop() if len(found) == 1 else None

    @staticmethod
    def _normalise_stored(resp) -> dict | None:
        """Convert a stored requests.Response-like object to the probe response dict."""
        if resp is None:
            return None
        try:
            status = getattr(resp, "status_code", None) or getattr(resp, "status", 0) or 0
            headers = dict(getattr(resp, "headers", {}) or {})
            body = getattr(resp, "text", "") or ""
            if not isinstance(body, str):
                body = ""
            return {"status": int(status), "headers": headers, "body": body}
        except Exception:
            return None

    def _send_probe(self, probe: dict) -> dict | None:
        """
        Send a discriminating HTTP probe.

        Returns a normalised response dict:
            {"status": int, "headers": dict, "body": str}
        or None on connection failure.

        Probes carrying a "_raw_mutation" (the Untangle-derived pairs) are
        replayed byte-for-byte over a raw socket — the mutation itself is
        the probe, so it is not rebuilt from method/path/headers. Probes
        with use_raw=True, HTTP version != HTTP/1.1, or omit_host=True are
        also sent raw, but assembled from their individual fields. Everything
        else uses http_client.send_request() (requests library).
        """
        req = probe.get("request", {})

        raw_mutation = req.get("_raw_mutation")
        if raw_mutation is not None:
            return self._send_raw_mutation(raw_mutation)

        method       = req.get("method", "GET")
        path         = req.get("path", "/")
        http_version = req.get("http_version", "HTTP/1.1")
        extra_hdrs   = req.get("extra_headers", {}) or {}
        body         = req.get("body")
        use_raw      = req.get("use_raw", False)
        omit_host    = req.get("omit_host", False)

        base_path = getattr(self.args, "base_path", "") or ""
        full_path = base_path + path if base_path else path
        url       = self._base_url + full_path

        needs_raw = use_raw or omit_host or http_version != "HTTP/1.1"

        if needs_raw:
            return self._send_raw_probe(method, full_path, http_version, extra_hdrs, omit_host, body)

        try:
            headers = dict(getattr(self.args, "headers", {}) or {})
            headers.update(extra_hdrs)
            resp = self.http_client.send_request(
                url=url,
                method=method,
                headers=headers,
                allow_redirects=False,
                timeout=None,
                data=body,
            )
            if resp is None:
                return None
            return {
                "status":  resp.status_code,
                "headers": dict(resp.headers),
                "body":    resp.text or "",
            }
        except Exception:
            return None

    def _send_raw_probe(
        self,
        method: str,
        path: str,
        http_version: str,
        extra_headers: dict,
        omit_host: bool,
        body: str | None = None,
    ) -> dict | None:
        """
        Send a hand-crafted HTTP request over a raw TCP/TLS socket.
        Used for probes that require HTTP version control, Host omission,
        or an explicit request body (e.g. the malformed Transfer-Encoding
        probe, which needs the body byte count to match Content-Length).
        """
        host_hdr = urlparse(self._base_url).netloc

        body_bytes = (body or "").encode("utf-8", errors="replace")

        lines = [f"{method} {path} {http_version}"]
        if not omit_host:
            lines.append(f"Host: {host_hdr}")
        lines.append("Connection: close")
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
        if body_bytes:
            # Recompute Content-Length from the actual body so headers and
            # body never disagree, even if the probe JSON specified a value.
            lines = [line for line in lines if not line.lower().startswith("content-length:")]
            lines.append(f"Content-Length: {len(body_bytes)}")
        lines += ["", ""]
        raw_request = "\r\n".join(lines).encode("utf-8", errors="replace") + body_bytes

        return self._transmit_raw(raw_request)

    def _send_raw_mutation(self, raw_mutation: str) -> dict | None:
        """
        Replay a byte-level request mutation from lyrord_probes.json's
        Untangle-derived pairs verbatim over a raw socket.

        These strings were captured against a placeholder "Host: hostname"
        during Untangle's own corpus collection; everything else (the
        malformed method, injected control characters, broken headers) is
        exactly what makes the probe discriminating, so only the Host line
        is swapped for the real target — the rest is sent unmodified.
        """
        host_hdr = urlparse(self._base_url).netloc
        request_text = re.sub(
            r"(?im)^(Host:\s*)hostname\s*$", rf"\1{host_hdr}", raw_mutation
        )
        raw_request = request_text.encode("utf-8", errors="replace")
        return self._transmit_raw(raw_request)

    def _transmit_raw(self, raw_request: bytes) -> dict | None:
        """Send raw request bytes over a TCP/TLS socket and parse the response."""
        parsed   = urlparse(self._base_url)
        scheme   = parsed.scheme
        hostname = parsed.hostname
        port     = parsed.port or (443 if scheme == "https" else 80)

        try:
            sock = socket.create_connection((hostname, port), timeout=10)
            if scheme == "https":
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode    = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=hostname)

            sock.sendall(raw_request)

            data = b""
            sock.settimeout(5)
            try:
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if len(data) > 65536:
                        break
            except socket.timeout:
                pass
            finally:
                sock.close()

            response = self._parse_raw_response(data)
            request_log.record_socket(raw_request, self._base_url, response)
            return response
        except Exception as error:
            request_log.record_socket(raw_request, self._base_url, error=error)
            return None

    @staticmethod
    def _parse_raw_response(data: bytes) -> dict | None:
        """Parse raw HTTP response bytes into normalised response dict."""
        try:
            text   = data.decode("utf-8", errors="replace")
            parts  = text.split("\r\n\r\n", 1)
            header_part = parts[0]
            body        = parts[1] if len(parts) > 1 else ""

            header_lines = header_part.split("\r\n")
            status_match = re.match(r"HTTP/[\d.]+ (\d+)", header_lines[0] if header_lines else "")
            status       = int(status_match.group(1)) if status_match else 0

            headers: dict[str, str] = {}
            for line in header_lines[1:]:
                if ": " in line:
                    k, _, v = line.partition(": ")
                    headers[k.lower()] = v

            return {"status": status, "headers": headers, "body": body}
        except Exception:
            return None

    def _match_response(self, response: dict, probe: dict) -> str | None:
        """
        Match a live HTTP response against the server signatures defined in
        the probe's 'behaviors' using Jaccard similarity.

        Returns the best-matching server key, or None if no signature scores
        above SIMILARITY_THRESHOLD.
        """
        resp_tokens = self._tokenize_response(response)
        behaviors   = probe.get("behaviors", {})

        best_match = None
        best_score = SIMILARITY_THRESHOLD   # must strictly exceed threshold

        for server, behavior in behaviors.items():
            sig_tokens = self._tokenize_signature(behavior)
            if not sig_tokens:
                continue
            score = self._jaccard(resp_tokens, sig_tokens)
            if score > best_score:
                best_score = score
                best_match = server

        return best_match

    def _tokenize_response(self, response: dict) -> set[str]:
        """Convert a live HTTP response into a token set for Jaccard comparison."""
        tokens: set[str] = set()

        tokens.add(f"status:{response.get('status', 0)}")

        skip_headers = {"date", "content-length", "last-modified", "etag", "expires", "age"}
        for k, v in (response.get("headers") or {}).items():
            k_lower = k.lower().strip()
            v_lower = str(v).lower()[:60].strip()
            tokens.add(f"hdr:{k_lower}")
            if k_lower not in skip_headers:
                tokens.add(f"hdrval:{k_lower}:{v_lower}")
                for word in re.findall(r"[a-zA-Z][\w/-]{2,}", v_lower):
                    tokens.add(f"hdrword:{word}")

        body = response.get("body", "") or ""
        for token in re.findall(r"[a-zA-Z0-9_./:-]{3,}", body)[:MAX_BODY_TOKENS]:
            tokens.add(f"body:{token.lower()}")

        return tokens

    def _tokenize_signature(self, behavior: dict) -> set[str]:
        """Convert a probe behavior definition into a token set."""
        tokens: set[str] = set()

        status = behavior.get("status")
        if status:
            tokens.add(f"status:{status}")

        for fragment in (behavior.get("body_contains") or []):
            for word in re.findall(r"[a-zA-Z0-9_./:-]{3,}", fragment):
                tokens.add(f"body:{word.lower()}")

        for hdr in (behavior.get("headers_present") or []):
            tokens.add(f"hdr:{hdr.lower()}")

        for hdr_val in (behavior.get("header_values") or []):
            if ":" in hdr_val:
                k, _, v = hdr_val.partition(":")
                tokens.add(f"hdrval:{k.lower().strip()}:{v.lower().strip()[:60]}")
                for word in re.findall(r"[a-zA-Z][\w/-]{2,}", v.lower()):
                    tokens.add(f"hdrword:{word}")

        return tokens

    @staticmethod
    def _jaccard(a: set[str], b: set[str]) -> float:
        """Compute Jaccard similarity between two token sets."""
        if not a or not b:
            return 0.0
        intersection = len(a & b)
        union        = len(a | b)
        return intersection / union if union else 0.0

    def _print(self, text: str, bullet: str = "TEXT", indent: int = 4, grey: bool = False) -> None:
        if grey:
            # Same style other modules use for -vv detail lines.
            ptprint(text, "ADDITIONS", not self.args.json, indent=indent, colortext=True)
        else:
            ptprint(text, bullet, not self.args.json, indent=indent)

    def _explain(self, text: str) -> None:
        """A line explaining the verdict: always in the log, on screen only with -vv (grey)."""
        request_log.note(text.strip())
        self._explanations.append(text.strip())
        if self.args.verbose:
            self._print(text, indent=8, grey=True)

    @staticmethod
    def stack_roles(n: int) -> list[str]:
        """Roles for an n-layer stack: PROXY first, WEBSERVER last, WAF in the middle of three."""
        roles = {0: "PROXY", n - 1: "WEBSERVER"}
        if n == 3:
            roles[1] = "WAF"
        return [roles.get(i, f"LAYER {i + 1}") for i in range(n)]

    @classmethod
    def format_stack(cls, stack: list[str]) -> str:
        """Nginx (PROXY) -> Apache (WEBSERVER); a middle layer of three is the WAF."""
        return " -> ".join(
            f"{_name(k)} ({role})" for k, role in zip(stack, cls.stack_roles(len(stack)))
        )

    @staticmethod
    def format_probe_counts(verdict: dict) -> str:
        """'Nginx 5, Apache 0 (of 5 answered)' — every conflicting technology listed."""
        hits = verdict["hits"]
        keys = sorted(verdict["server_set"], key=lambda k: (-hits[k], k))
        counts = ", ".join(f"{_name(k)} {hits[k]}" for k in keys)
        return f"{counts} (of {verdict['answered']} answered)"

    def _report(self, verdict: dict, group: str) -> None:
        self._explanations = []
        status = verdict["status"]
        stack  = verdict["stack"]
        unseen = verdict["unseen"]

        if status == VERDICT_INCONCLUSIVE:
            self._print(
                f"Order not determined: no response could be attributed to {_names(verdict['server_set'])}",
                "INFO",
            )
        elif status == VERDICT_FRONT_ONLY:
            front = _name(stack[0])
            self._print(
                f"{front} answers requests directly; {_names(unseen)} was not seen in any response",
                "INFO",
            )
            self._print(
                f"{_names(unseen)} is either hidden behind {front}, or a false positive from another test",
                indent=8,
            )
        else:
            qualifier = "" if status == VERDICT_CONFIRMED else " (probable)"
            self._print(f"Layer order{qualifier}: {self.format_stack(stack)}", "INFO")
            if unseen:
                self._print(
                    f"{_names(unseen)} was not seen in any response (hidden deeper, or a false positive)",
                    indent=8,
                )

        if verdict.get("derived_from"):
            server, role = verdict["derived_from"]
            self._explain(
                f"Derived: {_name(server)} runs only on {_name(OS_OF_SERVER[server])} "
                f"and is the {role} layer in the confirmed web server order",
            )
        elif status == VERDICT_CONFIRMED:
            s = verdict["splits"][0]
            front, back = s["split"]
            header = s.get("header_raw") or _name(front)
            self._explain(
                f"Proof: {s['label']} returned HTTP {s['status']} with header "
                f"'Server: {header}', but the body is {_name(back)}'s error page",
            )
        elif status == VERDICT_PROBABLE:
            self._explain(
                "No response proved the order; the technology answering most probes is assumed to be in front",
            )

        if verdict["answered"]:
            self._explain(f"Discriminating probes: {self.format_probe_counts(verdict)}")

        # Everything below explains how the verdict was reached: -vv only, grey.
        if not self.args.verbose:
            self._store(verdict, group)
            return

        self._print_observations(verdict["observations"])
        self._store(verdict, group)

    def _store(self, verdict: dict, group: str) -> None:
        status = verdict["status"]
        # Only a proven order may change how Summary categorises technologies
        # (e.g. Nginx moved from "Web Server" to "Load Balancer" as a proxy).
        if status == VERDICT_CONFIRMED and group == GROUP_WEB:
            for key, role in zip(verdict["stack"], self.stack_roles(len(verdict["stack"]))):
                pid = KEY_TO_PRODUCT_ID.get(key)
                if pid is not None:
                    storage.set_layer_role(pid, role)

        if status in (VERDICT_CONFIRMED, VERDICT_PROBABLE):
            # No technology name: this is a finding about the stack, not a
            # technology, and must not show up as "LayerOrder" under Other in
            # the summary or as a node in the JSON output.
            storage.add_to_storage(
                vulnerability="PTV-WEB-INFO-LYRORD",
                description=f"{group} layer order: {self.format_stack(verdict['stack'])} [{status}]",
            )
            request_log.add_poc("PTV-WEB-INFO-LYRORD", lines=[
                f"{group} layer order ({status}): {self.format_stack(verdict['stack'])}",
                *self._explanations,
            ])

    def _print_observations(self, observations: list[dict]) -> None:
        if not observations:
            return
        self._print("Responses:", indent=8, grey=True)
        width = max(len(o["label"]) for o in observations)
        for o in observations:
            if o["split"]:
                front, back = o["split"]
                what = f"Server: {_name(front)}, body: {_name(back)}  <- split"
            elif o["is_probe"]:
                what = f"-> {_name(o['match'])}" if o["match"] else "-> no match"
            else:
                parts = []
                if o["header_key"]:
                    parts.append(f"Server: {_name(o['header_key'])}")
                if o["body_key"]:
                    parts.append(f"body: {_name(o['body_key'])}")
                what = ", ".join(parts) or "not attributable"
            self._print(f"{o['label']:<{width}}  HTTP {o['status']:<3}  {what}", indent=12, grey=True)

    def _load_probes(self) -> dict:
        """
        Load probe definitions from lyrord_probes.json via helpers.load_definitions
        (same loader used by e.g. WSRHO), stripping metadata keys (prefix '_').
        """
        raw = self.helpers.load_definitions("lyrord_probes.json")
        if not raw or not isinstance(raw, dict):
            return {}
        return {k: v for k, v in raw.items() if not k.startswith("_")}

    def _load_errpage_patterns(self) -> list[tuple[re.Pattern, str]]:
        """
        Compile the errpage.json patterns (shared with the error-page module)
        for products LYRORD knows, as (regex, server key) pairs.
        """
        raw = self.helpers.load_definitions("errpage.json")
        patterns = raw.get("patterns", []) if isinstance(raw, dict) else []
        compiled = []
        for entry in patterns:
            key = PRODUCT_ID_TO_KEY.get(entry.get("product_id"))
            if not key or not entry.get("pattern"):
                continue
            flags = 0
            for ch in entry.get("flags", ""):
                flags |= {"i": re.IGNORECASE, "s": re.DOTALL, "m": re.MULTILINE}.get(ch, 0)
            try:
                compiled.append((re.compile(entry["pattern"], flags), key))
            except re.error:
                continue
        return compiled

def run(
    args: object,
    ptjsonlib: object,
    helpers: object,
    http_client: object,
    responses: StoredResponses,
) -> None:
    """Entry point for running the LYRORD module."""
    LYRORD(args, ptjsonlib, helpers, http_client, responses).run()
