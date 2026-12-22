"""
PLLNG - Programming Language Detection Module

This module implements detection of web programming languages
based on file extensions found in linked resources or
by checking common filenames on the target web server.

It uses HTTP requests and HTML parsing to infer the backend
language and reports findings via ptjsonlib.

Classes:
    PLLNG: Main detector class.

Functions:
    run: Entry point to execute the detection.

Usage:
    PLLNG(args, ptjsonlib, helpers, http_client, responses).run()

"""

import json
import os
import re
import secrets
from urllib.parse import urlparse, urljoin

from helpers.result_storage import storage
from helpers.stored_responses import StoredResponses
from helpers.products import get_product_manager
from helpers.request_log import request_log
from ptlibs import ptjsonlib, ptmisclib, ptnethelper
from ptlibs.ptprinthelper import ptprint

from bs4 import BeautifulSoup

__TESTLABEL__ = "Test programming language detection via file extensions"

# Two pages sharing at least this part of their words are the same page.
_SAME_PAGE_THRESHOLD = 0.9
_TOKEN_PATTERN = re.compile(r"\w{3,}")


class PLLNG:
    """
    PLLNG performs language detection or processing tasks related to language.

    This class is responsible for detecting or handling language-specific logic
    within the application. It may interact with text data, perform analysis,
    or manage language resources.
    """

    def __init__(self, args: object, ptjsonlib: object, helpers: object, http_client: object, responses: StoredResponses) -> None:
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.helpers = helpers
        self.http_client = http_client
        self.product_manager = get_product_manager()

        # Unpack stored responses
        self.response_hp = responses.resp_hp
        self.response_404 = responses.resp_404

        self.extensions = self.helpers.load_definitions("pllng.json")

        # Responses to nonexistent files, fetched only when needed
        self._control_responses = {}
        self._poc = {"responses": [], "lines": []}

    def run(self):
        """
        Runs the programming language detection process.

        Uses a pre-fetched homepage response.
        Detects programming language by examining linked resources or, if that fails,
        by dictionary attack, then reports the result.
        """
        ptprint(__TESTLABEL__, "TITLE", not self.args.json, colortext=True)
        base_url = self.args.url.rstrip("/")
        base_path = getattr(self.args, 'base_path', '') or ''
        resp = self.response_hp
        html = resp.text
        # Construct full base URL with path for link detection
        full_base_url = urljoin(base_url, base_path) if base_path else base_url
        result = self._find_language_by_link(html, full_base_url)

        if result:
            vuln_code = "PTV-WEB-INFO-LNGEX"
        else:
            result = self._dictionary_attack(base_url, base_path)
            vuln_code = "PTV-WEB-INFO-LNGHP"

        self._report(result, vuln_code)

    def _find_language_by_link(self, html, base_url):
        """
        Parses HTML to detect programming language by examining resource URLs.

        Args:
            html (str): HTML content of the base URL.
            base_url (str): Base URL for resolving relative links.

        Returns:
            dict or None: Extension metadata if detected, otherwise None.
        """
        soup = BeautifulSoup(html, "html.parser")
        netloc = urlparse(base_url).netloc

        tag_attrs = [
            ("a", "href"),
            ("link", "href"),
            ("script", "src"),
            ("img", "src"),
            ("form", "action")
        ]

        for tag, attr in tag_attrs:
            for element in soup.find_all(tag):
                url = element.get(attr)
                if not url:
                    continue
                abs_url = urljoin(base_url, url)
                parsed = urlparse(abs_url)

                if parsed.netloc == "" or parsed.netloc == netloc:
                    for ext_entry in self.extensions:
                        ext = ext_entry["extension"]
                        if abs_url.lower().endswith(f".{ext}"):
                            request_log.note(f"Match: {abs_url} (linked from the homepage, no request needed)")
                            self._poc = {
                                "responses": [self.response_hp],
                                "lines": [f"The homepage links to {abs_url} (<{tag} {attr}=\"{url}\">)"],
                            }
                            if self.args.verbose:
                                ptprint(f"Match: {abs_url}", "ADDITIONS", not self.args.json, indent=4, colortext=True)
                            return ext_entry
        return None

    def _dictionary_attack(self, base_url, base_path):
        """
        Attempts to detect programming language by checking common filenames with known extensions.

        A 200 response counts only if the server answers differently for
        files that do not exist (see _is_catch_all).

        Args:
            base_url (str): Base URL to test.
            base_path (str): Base path to append test strings after.

        Returns:
            dict or None: Extension metadata if a matching file is found, otherwise None.
        """
        candidates = ["index", "default"]
        for name in candidates:
            for ext_entry in self.extensions:
                ext = ext_entry["extension"]
                test_url = self._build_url(base_url, base_path, f"{name}.{ext}")
                resp = self.helpers.fetch(test_url, allow_redirects=True)
                if resp is None or resp.status_code != 200:
                    continue
                if self._is_catch_all(resp, base_url, base_path, name, ext):
                    request_log.note(f"Ignored: {test_url} (same response as for a nonexistent file)")
                    if self.args.verbose:
                        ptprint(f"Ignored: {test_url} (same response as for a nonexistent file)", "ADDITIONS", not self.args.json, indent=4, colortext=True)
                    continue
                request_log.note(f"Match: {test_url} (differs from the response for a nonexistent file)")
                self._poc = {
                    "responses": [resp] + [c for c, _ in self._control_responses.values() if c is not None],
                    "lines": [f"{name}.{ext} exists: its response differs from the responses for nonexistent files"],
                }
                if self.args.verbose:
                    ptprint(f"Match: {test_url}", "ADDITIONS", not self.args.json, indent=4, colortext=True)
                return ext_entry
        return None

    @staticmethod
    def _build_url(base_url, base_path, filename):
        """Returns the URL of a file placed directly under base_path."""
        return urljoin(base_url, f"{base_path}/{filename}")

    def _is_catch_all(self, resp, base_url, base_path, name, ext):
        """
        Checks whether the server returns the same page for nonexistent files.

        Two controls are compared, because servers may route by file name or
        by extension: the same name with a random extension (index.<random>)
        and a random name with the same extension (<random>.php).

        Args:
            resp (Response): 200 response for name.ext.
            base_url (str): Base URL to test.
            base_path (str): Base path the file was requested under.
            name (str): Tested file name without extension.
            ext (str): Tested extension.

        Returns:
            bool: True if the response is no evidence that the file exists.
        """
        for key in ((name, None), (None, ext)):
            if key not in self._control_responses:
                # Leading letter keeps the random part a plausible name/extension
                filename = ".".join(part or f"x{secrets.token_hex(5)}" for part in key)
                control = self.helpers.fetch(self._build_url(base_url, base_path, filename), allow_redirects=True)
                self._control_responses[key] = (control, filename)
            control, filename = self._control_responses[key]
            if control is not None and self._is_same_page(resp, f"{name}.{ext}", control, filename):
                return True
        return False

    @staticmethod
    def _is_same_page(resp, resp_file, control, control_file):
        """Compares two responses, ignoring the requested file name echoed in the page."""
        if resp.status_code != control.status_code:
            return False
        # Different files redirected to one URL
        if resp.url == control.url:
            return True

        text = (resp.text or "").replace(resp_file, "")
        control_text = (control.text or "").replace(control_file, "")
        if text == control_text:
            return True

        tokens = set(_TOKEN_PATTERN.findall(text.lower()))
        control_tokens = set(_TOKEN_PATTERN.findall(control_text.lower()))
        union = tokens | control_tokens
        return bool(union) and len(tokens & control_tokens) / len(union) >= _SAME_PAGE_THRESHOLD

    def _report(self, result, vuln_code):
        """
        Reports the detected programming language via ptjsonlib and prints output.

        Args:
            result (dict or None): Detected extension metadata or None if detection failed.
            vuln_code (str): Vuln code reflecting how the language was detected:
                PTV-WEB-INFO-LNGEX  – extension found in a linked URL
                PTV-WEB-INFO-LNGHP  – confirmed by direct access to index.<ext>
        """
        if result:
            # Get product info from product_id
            product_id = result.get("product_id")
            if not product_id:
                ptprint(f"It was not possible to identify the programming language", "INFO", not self.args.json, indent=4)
                return
            
            product = self.product_manager.get_product_by_id(product_id)
            if not product:
                ptprint(f"It was not possible to identify the programming language", "INFO", not self.args.json, indent=4)
                return
            
            display_name = product.get("our_name", "Unknown")
            category_name = self.product_manager.get_category_name(product.get("category_id"))
            
            products = product.get('products', [])
            technology = products[0] if (products and products[0] is not None) else product.get("our_name", "Unknown")
            
            probability = result.get("probability", 100)
            storage.add_to_storage(technology=technology, technology_type=category_name, vulnerability=vuln_code, probability=probability, product_id=product_id)
            request_log.add_poc(vuln_code, responses=self._poc["responses"], lines=self._poc["lines"])
            ptprint(f"Identified language: {display_name}", "VULN", not self.args.json, indent=4, end=" ")
            ptprint(f"({probability}%)", "ADDITIONS", not self.args.json, colortext=True)
        else:
            ptprint(f"It was not possible to identify the programming language", "INFO", not self.args.json, indent=4)

def run(args: object, ptjsonlib: object, helpers: object, http_client: object, responses: StoredResponses):
    """Entry point for running the PLLNG detection."""
    PLLNG(args, ptjsonlib, helpers, http_client, responses).run()