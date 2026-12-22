"""
Module for identifying technologies from HTTP cookies.

Analyzes Set-Cookie headers to detect web technologies, frameworks,
and platforms based on cookie names and values using predefined patterns.
"""

import re
from ptlibs.ptprinthelper import ptprint
from helpers.result_storage import storage
from helpers.request_log import request_log
from helpers.stored_responses import StoredResponses
from helpers.products import get_product_manager

__TESTLABEL__ = "Test for cookie-based technology identification"


class COOK:
    """
    Cookie analyzer for technology detection.
    
    Processes Set-Cookie headers to identify web technologies, frameworks,
    programming languages, and platforms based on cookie name and value patterns.
    """
    
    def __init__(self, args, ptjsonlib, helpers, http_client, responses: StoredResponses):
        """
        Initialize the cookie analyzer.
        
        Args:
            args: Command line arguments and configuration settings.
            ptjsonlib: JSON processing library instance.
            helpers: Helper utilities for loading configuration files.
            http_client: HTTP client instance.
            responses: Container with pre-fetched responses.
        """
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.helpers = helpers
        self.http_client = http_client
        self.product_manager = get_product_manager()
        
        self.response_hp = responses.resp_hp
        self.response_404 = responses.resp_404
        self.raw_response_400 = responses.raw_resp_400
        
        self.definitions = self.helpers.load_definitions("cook.json")
        
        # Load Wappalyzer cookie definitions (new format)
        self.wapp_definitions = self.helpers.load_definitions("cook_from_wappalyzer.json")
    
    def run(self):
        """
        Main entry point for cookie analysis.
        
        Extracts cookies from all available responses and analyzes them
        for technology identification patterns.
        """
        ptprint(__TESTLABEL__, "TITLE", not self.args.json, colortext=True)
        
        all_cookies = self._collect_all_cookies()
        
        if not all_cookies:
            ptprint("No cookies found in responses", "INFO", not self.args.json, indent=4)
            return
        
        #if self.args.verbose:
        #    ptprint(f"Found {len(all_cookies)} unique cookies to analyze", "INFO", not self.args.json, indent=4)
        
        technologies_found = self._analyze_cookies(all_cookies)
        
        if not technologies_found:
            ptprint("No technologies identified from cookies", "INFO", not self.args.json, indent=4)
    
    def _collect_all_cookies(self):
        """
        Collect all cookies from available responses.
        
        Returns:
            dict: Dictionary of cookie names to their values and raw headers.
        """
        all_cookies = {}
        
        if self.response_hp:
            cookies = self._extract_cookies_from_response(self.response_hp)
            all_cookies.update(self._with_source(cookies, self.response_hp))
        
        if self.response_404:
            cookies = self._extract_cookies_from_response(self.response_404)
            all_cookies.update(self._with_source(cookies, self.response_404))
        
        if self.raw_response_400:
            cookies = self._extract_cookies_from_raw_response(self.raw_response_400)
            all_cookies.update(self._with_source(cookies, self.raw_response_400))
        
        return all_cookies
    
    @staticmethod
    def _with_source(cookies, response):
        """Remember which response set each cookie, for the poc."""
        for info in cookies.values():
            info['response'] = response
        return cookies

    def _extract_cookies_from_response(self, response):
        """
        Extract cookies from a standard response object.
        
        Args:
            response: HTTP response object with headers.
            
        Returns:
            dict: Dictionary of cookie names to their values and raw headers.
        """
        cookies = {}
        
        if not response or not hasattr(response, 'headers'):
            return cookies
        
        set_cookie_headers = []
        
        if hasattr(response, 'raw') and hasattr(response.raw, 'headers'):
            for header_name, header_value in response.raw.headers.items():
                if header_name.lower() == 'set-cookie':
                    set_cookie_headers.append(header_value)

        elif hasattr(response, 'headers'):
            for header_name, header_value in response.headers.items():
                if header_name.lower() == 'set-cookie':
                    if isinstance(header_value, list):
                        set_cookie_headers.extend(header_value)
                    else:
                        set_cookie_headers.append(header_value)
        
        for cookie_header in set_cookie_headers:
            parsed = self._parse_cookie_header(cookie_header)
            cookies.update(parsed)
        
        if hasattr(response, 'cookies'):
            for cookie in response.cookies:
                if cookie.name not in cookies:
                    cookies[cookie.name] = {
                        'value': cookie.value,
                        'raw': f"{cookie.name}={cookie.value}"
                    }
        
        return cookies
    
    def _extract_cookies_from_raw_response(self, raw_response):
        """
        Extract cookies from a raw response object.
        
        Args:
            raw_response: Raw HTTP response object.
            
        Returns:
            dict: Dictionary of cookie names to their values.
        """
        cookies = {}
        
        if not raw_response:
            return cookies
        
        if hasattr(raw_response, 'headers'):
            headers = raw_response.headers
        elif hasattr(raw_response, 'raw') and hasattr(raw_response.raw, 'headers'):
            headers = raw_response.raw.headers
        else:
            return cookies
        
        for header_name, header_value in headers.items():
            if header_name.lower() == 'set-cookie':
                parsed = self._parse_cookie_header(header_value)
                cookies.update(parsed)
        
        return cookies
    
    def _parse_cookie_header(self, cookie_header):
        """
        Parse a Set-Cookie header string.
        
        Args:
            cookie_header: Raw Set-Cookie header value.
            
        Returns:
            dict: Parsed cookie information.
        """
        cookies = {}
        
        if '=' in cookie_header:
            parts = cookie_header.split(';')[0].split('=', 1)
            if len(parts) == 2:
                name = parts[0].strip()
                value = parts[1].strip()
                cookies[name] = {
                    'value': value,
                    'raw': cookie_header
                }
        
        return cookies
    
    def _analyze_cookies(self, cookies):
        """
        Analyze cookies against defined patterns.
        Priority: Value-based patterns (with value_regex) are checked before name-only patterns.
        Allows multiple matches per cookie for layered detection (e.g., Tomcat + Java).

        Vuln codes:
            PTV-WEB-INFO-TEDEFSIDFRM  – detection based on cookie value format
            PTV-WEB-INFO-TEDEFNAME    – detection based on cookie name only

        If the same product is identified by both methods across different cookies,
        it is stored once with both vuln codes merged.

        Args:
            cookies: Dictionary of cookie names to their information.

        Returns:
            int: Number of technologies found.
        """
        technologies_found = 0

        # Merge patterns from both definition files
        all_patterns = list(self.definitions) if self.definitions else []
        if self.wapp_definitions:
            if isinstance(self.wapp_definitions, list):
                all_patterns.extend(self.wapp_definitions)
            elif isinstance(self.wapp_definitions, dict) and 'cookies' in self.wapp_definitions:
                all_patterns.extend(self.wapp_definitions['cookies'])

        # ── Categorize patterns into two lists ────────────────────────────────
        # Value-based: more specific – matched by both name AND value regex
        value_patterns = [p for p in all_patterns if p.get("value_regex")]
        # Name-based: matched by cookie name only (no value_regex)
        name_patterns  = [p for p in all_patterns if not p.get("value_regex")]

        # Deferred storage: product_id -> {vuln_codes, display data}
        # Allows merging vuln codes when the same product is found via both methods.
        storage_tracker = {}  # {product_id: {"vuln_codes": set(), "data": {...}}}

        for cookie_name, cookie_info in cookies.items():
            cookie_value = cookie_info.get('value', '')

            # 1) Check value-based patterns first (more specific)
            for pattern in value_patterns:
                if self._match_cookie_pattern(cookie_name, cookie_value, pattern):
                    product_id = pattern.get('product_id')
                    self._display_match(cookie_name, cookie_value, pattern, cookie_info)
                    technologies_found += 1
                    if product_id:
                        if product_id not in storage_tracker:
                            storage_tracker[product_id] = {
                                "vuln_codes": set(),
                                "pattern":    pattern,
                                "cookie_name":  cookie_name,
                                "cookie_value": cookie_value,
                                "cookie_info":  cookie_info,
                            }
                        storage_tracker[product_id]["vuln_codes"].add("PTV-WEB-INFO-TEDEFSIDFRM")
                    break  # only the first (most-specific) value-based match per cookie

            # 2) Always check name-based patterns for layered detection (e.g., Tomcat + Java).
            # If the same product was already found via a value pattern, merge vuln codes only
            # (no duplicate display).  If it is a different product, display and store it too.
            for pattern in name_patterns:
                if self._match_cookie_pattern(cookie_name, cookie_value, pattern):
                    product_id = pattern.get('product_id')
                    if product_id and product_id in storage_tracker:
                        # Same product already detected via value pattern – merge vuln code only
                        storage_tracker[product_id]["vuln_codes"].add("PTV-WEB-INFO-TEDEFNAME")
                    else:
                        # Different (or new) product – show it as a direct detection
                        self._display_match(cookie_name, cookie_value, pattern, cookie_info)
                        technologies_found += 1
                        if product_id:
                            if product_id not in storage_tracker:
                                storage_tracker[product_id] = {
                                    "vuln_codes": set(),
                                    "pattern":    pattern,
                                    "cookie_name":  cookie_name,
                                    "cookie_value": cookie_value,
                                    "cookie_info":  cookie_info,
                                }
                            storage_tracker[product_id]["vuln_codes"].add("PTV-WEB-INFO-TEDEFNAME")
                    break  # only the first name-based match per cookie

        # ── Store once per product_id, with all discovered vuln codes ─────────
        for product_id, track in storage_tracker.items():
            self._store_match(product_id, track)

        return technologies_found
    
    def _match_cookie_pattern(self, cookie_name, cookie_value, pattern):
        """
        Check if a cookie matches a pattern definition.
        
        Args:
            cookie_name: Name of the cookie.
            cookie_value: Value of the cookie.
            pattern: Pattern definition dictionary.
            
        Returns:
            bool: True if the cookie matches the pattern.
        """
        name_regex = pattern.get("name_regex")
        if name_regex:
            if not re.match(name_regex, cookie_name, re.IGNORECASE):
                return False
        
        value_regex = pattern.get("value_regex")
        if value_regex and cookie_value:
            if not re.match(value_regex, cookie_value, re.IGNORECASE):
                return False
        
        return True
    
    def _display_match(self, cookie_name, cookie_value, pattern, cookie_info):
        """
        Display a successful pattern match.

        Called for every match – the same technology can be shown multiple times
        when it is detected from different cookies.

        Args:
            cookie_name: Name of the cookie that matched.
            cookie_value: Value of the cookie.
            pattern: Pattern definition that matched.
            cookie_info: Full cookie information.
        """
        product_id = pattern.get("product_id")
        if not product_id:
            return

        product = self.product_manager.get_product_by_id(product_id)
        if not product:
            return

        display_name    = product.get("our_name", "Unknown")
        technology_type = self.product_manager.get_category_name(product.get("category_id"))
        probability     = pattern.get("probability", 100)

        self._display_result(display_name, technology_type, cookie_name, cookie_value, probability)

    def _store_match(self, product_id, track):
        """
        Persist a single deduplicated detection to result storage.

        Args:
            product_id: Product ID of the detected technology.
            track: Dict with keys ``vuln_codes`` (set), ``pattern``,
                   ``cookie_name``, and ``cookie_value``.
        """
        product = self.product_manager.get_product_by_id(product_id)
        if not product:
            return

        products      = product.get('products', [])
        technology    = products[0] if products else product.get('our_name', 'Unknown')
        technology_type = self.product_manager.get_category_name(product.get("category_id"))

        pattern     = track["pattern"]
        cookie_name = track["cookie_name"]
        description = pattern.get("description", "")
        probability = pattern.get("probability", 100)

        storage_description = f"Cookie '{cookie_name}'"
        if description:
            storage_description += f": {description}"

        # Merge vuln codes when detected by both name AND value
        # e.g. "PTV-WEB-INFO-TEDEFNAME, PTV-WEB-INFO-TEDEFSIDFRM"
        vuln_code = ", ".join(sorted(track["vuln_codes"]))

        cookie_info = track.get("cookie_info") or {}
        request_log.add_poc(vuln_code, response=cookie_info.get("response"), lines=[
            f"Set-Cookie: {cookie_info.get('raw') or cookie_name + '=' + track['cookie_value']}"
        ])

        storage.add_to_storage(
            technology=technology,
            technology_type=technology_type,
            description=storage_description,
            vulnerability=vuln_code,
            probability=probability,
            product_id=product_id
        )
    
    def _display_result(self, display_name, technology_type, cookie_name, cookie_value, probability):
        """
        Display the identified technology result.
        
        Args:
            display_name: Display name for the technology (our_name).
            technology_type: Type of technology.
            cookie_name: Cookie name that provided the detection.
            cookie_value: Cookie value.
        """
        type_display = self._format_type_display(technology_type)
        main_message = f"{display_name} ({type_display})"
        
        # Display verbose cookie info on separate line before technology
        if self.args.verbose:
            detail_parts = [f"Cookie '{cookie_name}'"]
            if cookie_value:
                display_value = cookie_value[:30] + "..." if len(cookie_value) > 30 else cookie_value
                detail_parts.append(f" = '{display_value}'")
            detail_message = "".join(detail_parts)
            ptprint(detail_message, "ADDITIONS", not self.args.json, indent=4, colortext=True)
        
        ptprint(main_message, "VULN", not self.args.json, end=" ", indent=4)
        ptprint(f"({probability}%)", "ADDITIONS", not self.args.json, colortext=True)
    
    def _format_type_display(self, technology_type):
        """
        Format technology type for display.
        
        Args:
            technology_type: Technology type string.
            
        Returns:
            str: Human-readable type string.
        """
        display_mapping = {
            "WebApp": "WebApp",
            "FrontendFramework": "Frontend Framework",
            "BackendFramework": "Backend Framework",
            "Interpret": "Programming Language",
            "LoadBalancer": "Load Balancer",
            "OAuth2Server": "OAuth2 Server",
            "CDN": "CDN",
            "CloudPlatform": "Cloud Platform",
            "Analytics": "Analytics",
            "WebServer": "Web Server"
        }
        return display_mapping.get(technology_type, technology_type)


def run(args, ptjsonlib, helpers, http_client, responses: StoredResponses):
    """Entry point for running the Cookie detection."""
    COOK(args, ptjsonlib, helpers, http_client, responses).run()