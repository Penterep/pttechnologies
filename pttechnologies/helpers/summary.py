"""
Module for generating summary output of identified technologies.

Provides both console output with formatted tables and JSON output
with structured nodes and properties for vulnerability scanning results.
"""

import json
import uuid
import sys
from helpers.result_storage import storage
from helpers.request_log import request_log
from helpers.products import get_product_manager
from ptlibs.ptprinthelper import ptprint

class Summary:
    """
    Summary generator for vulnerability scan results.
    
    Processes stored scan results to generate either formatted console output
    or structured JSON output containing identified technologies, their
    probabilities, and associated metadata.
    
    Attributes:
        args: Command line arguments and configuration.
        ptjsonlib: JSON processing library instance.
        product_manager: ProductManager instance for product and category definitions.
    """
    
    UNCLASSIFIED = "Unclassified"

    def __init__(self, args, ptjsonlib):
        """
        Initialize the summary generator.
        
        Args:
            args: Command line arguments and configuration settings.
            ptjsonlib: JSON processing library instance.
        """
        self.args = args
        self.ptjsonlib = ptjsonlib
        self.product_manager = get_product_manager()
        
        # Legacy category mapping for backward compatibility
        self.legacy_categories = {
            "Operating System": ["Os"],
            "Web Server": ["WebServer"],
            "Web App": ["WebApp"],
            "Proxy / WAF": ["Proxy", "WAF", "CDN","ELB"],
            "Plugins": ["Plugin"],
            "Templates": ["Template"],
            "Database": ["Database"],
            "Programming Language": ["Interpret", "BackendFramework", "FrontendFramework"],
            "Other": [],
            self.UNCLASSIFIED: []
        }
        
        # Load categories from definitions
        self.categories = self._load_categories()
    
    def _load_categories(self):
        try:
            categories_data = self.product_manager.get_categories()
            category_map = {}
            self.core_category_ids = set()
            for cat in categories_data:
                cat_name = cat.get('name', 'Other')
                cat_id = cat.get('id')
                category_map[cat_name] = []
                if cat_id and cat_id <= 16:
                    self.core_category_ids.add(cat_name)
            if not category_map:
                return self.legacy_categories
            category_map[self.UNCLASSIFIED] = []
            return category_map
        except Exception:
            self.core_category_ids = set()
            return self.legacy_categories
    
    def run(self):
        """
        Main entry point for summary generation.
        
        Generates either console output or JSON output based on configuration.
        For JSON output, always generates the base structure even if no results.
        
        Returns:
            None
        """
        if self.args.json:
            self._generate_json_output()
        else:
            if not storage.get_all_records():
                return
            self._generate_console_output()
    
    def _generate_console_output(self):
        """
        Generate formatted console output showing identified technologies by categories.
        
        Displays technologies grouped by category, sorted by probability in descending order.
        
        Returns:
            None
        """
        ptprint("Summary: Identified Technologies", "TITLE", True, colortext=True, newline_above=True)
        
        technologies = storage.get_technologies_with_version()
        
        if not technologies:
            ptprint("No technologies identified", "INFO", True, indent=4)
            return
        
        categorized_techs = self._categorize_technologies(technologies)
        
        for category_name in self.categories.keys():
            techs_in_category = categorized_techs.get(category_name, [])
            is_core_category = category_name in self.core_category_ids
            if techs_in_category or is_core_category:
                self._display_category(category_name, techs_in_category)
    
    def _categorize_technologies(self, technologies):
        """
        Categorize technologies based on their type and calculate probabilities.
        Shows only the most specific version per technology (same display_name, product_id, technology_type).
        Duplicates are only shown in verbose mode (-vv).
        
        Args:
            technologies: List of technology information dictionaries.
            
        Returns:
            Dictionary with categories as keys and lists of technology info as values.
        """
        categorized = {}
        
        # Get all records directly from storage to handle multiple product_ids for same technology
        all_records = storage.get_all_records()
        
        # Group records by (technology, product_id, technology_type) to merge version ranges
        grouped_records = {}
        
        for record in all_records:
            technology = record.get("technology")
            if not technology:
                continue
            
            product_id = record.get("product_id")
            technology_type = record.get("technology_type") or self.UNCLASSIFIED

            # Normalize technology_type using product database if product_id is available
            if product_id:
                product = self.product_manager.get_product_by_id(product_id)
                if product:
                    category_id = product.get("category_id")
                    if category_id:
                        normalized_type = self.product_manager.get_category_name(category_id)
                        if normalized_type:
                            technology_type = normalized_type
            
            # Group key: same technology, product_id, and type
            group_key = (technology, product_id, technology_type)
            
            if group_key not in grouped_records:
                grouped_records[group_key] = []
            
            grouped_records[group_key].append(record)
        
        # Process grouped records and create tech entries
        for (technology, product_id, technology_type), records in grouped_records.items():
            category = self._find_category(technology_type)
            category = self._apply_layer_role(category, product_id)

            display_name = technology
            if product_id:
                product = self.product_manager.get_product_by_id(product_id)
                if product:
                    display_name = product.get("our_name", technology)
            
            # Check if we have version ranges
            if category not in categorized:
                categorized[category] = []
            
            # Separate records into ranges and specific versions (including None)
            range_records = [r for r in records if r.get("version_min") or r.get("version_max")]
            version_records = [r for r in records if (r.get("version")) or not (r.get("version_min") or (r.get("version_max")))]
            
            all_entries = []
            
            # 1. Add version range entry if exists
            if range_records:
                max_probability = max(r.get("probability", 0) for r in range_records)
                version_min = None
                version_max = None
                
                for r in range_records:
                    if r.get("version_min"):
                        version_min = r.get("version_min")
                    if r.get("version_max"):
                        version_max = r.get("version_max")
                
                tech_entry = {
                    "name": display_name,
                    "version": None,
                    "version_min": version_min,
                    "version_max": version_max,
                    "probability": max_probability,
                    "type": technology_type,
                    "product_id": product_id,
                    "specificity": 1
                }
                all_entries.append(tech_entry)
            
            # 2. Add specific version entries
            if version_records:
                version_groups = {}
                for record in version_records:
                    ver = record.get("version")
                    if ver not in version_groups:
                        version_groups[ver] = []
                    version_groups[ver].append(record)
                
                for ver, ver_records in version_groups.items():
                    max_prob = max(r.get("probability", 0) for r in ver_records)
                    
                    tech_entry = {
                        "name": display_name,
                        "version": ver,
                        "version_min": None,
                        "version_max": None,
                        "probability": max_prob,
                        "type": technology_type,
                        "product_id": product_id,
                        "specificity": 2 if ver else 0
                    }
                    all_entries.append(tech_entry)
            
            # Select only the most specific version(s) for display
            if all_entries:
                all_entries.sort(key=lambda x: (x["specificity"], x["probability"]), reverse=True)
                
                if self.args.verbose:
                    # In verbose mode, mark duplicates (all except first) for ADDITIONS display
                    for idx, entry in enumerate(all_entries):
                        entry["is_duplicate"] = (idx > 0)  # First entry is primary, rest are duplicates
                        entry.pop("specificity", None)
                        categorized[category].append(entry)
                else:
                    # Normal mode: only show the best entry
                    best_entry = all_entries[0]
                    best_entry.pop("specificity", None)
                    categorized[category].append(best_entry)
        
        for category in categorized:
            categorized[category].sort(key=lambda x: x["probability"], reverse=True)
        
        return categorized
    
    # Where a web server goes in the summary when LYRORD has proven it is not
    # the origin server.
    LAYER_ROLE_CATEGORY = {
        "PROXY": "Load Balancer / Proxy",
        "WAF":   "CDN / WAF",
    }

    def _apply_layer_role(self, category, product_id):
        """
        Move a web server that LYRORD confirmed as a front/middle layer out of
        "Web Server" (e.g. Nginx in front of Apache -> "Load Balancer / Proxy").
        Only plain web servers are moved; anything already in another
        category stays where it is.
        """
        if category != "Web Server":
            return category
        target = self.LAYER_ROLE_CATEGORY.get(storage.get_layer_role(product_id))
        if not target or target not in self.categories:
            return category
        return target

    def _find_category(self, technology_type):
        """
        Find the appropriate category for a technology type.
        
        Args:
            technology_type: The type of technology to categorize (can be category name from new system).
            
        Returns:
            String representing the category name.
        """
        if not technology_type:
            return "Other"

        if technology_type == self.UNCLASSIFIED:
            return self.UNCLASSIFIED

        if technology_type in self.categories:
            return technology_type
        
        legacy_to_new = {
            "Web App": "Web Application",
            "Operating System": "OS",
            "Web Server": "Web Server",
            "Programming Language": "Programming Language"
        }
        
        for category, types in self.legacy_categories.items():
            if technology_type in types:
                new_category = legacy_to_new.get(category, category)
                if new_category in self.categories:
                    return new_category
                if category in self.categories:
                    return category
                return category
        
        return "Other"
    
    def _format_cpe_as_link(self, cpe_string, cve_url):
        """
        Format CPE string as a clickable hyperlink using ANSI escape codes.
        
        Uses OSC 8 escape sequence for terminal hyperlinks, which is supported
        by modern terminals (Windows Terminal, WSL, iTerm2, etc.).
        The text is colored gray to indicate it's a clickable link.
        
        Args:
            cpe_string: The CPE string to display
            cve_url: The CVE details URL to link to (or None)
            
        Returns:
            Formatted string with hyperlink escape codes and gray color if URL is available,
            otherwise returns the plain CPE string.
        """
        if not cve_url:
            return cpe_string
        
        # ANSI escape sequence for hyperlinks (OSC 8)
        # Format: ESC]8;;URLESC\TEXTESC]8;;ESC\
        # ESC is \x1b, and we need ESC followed by literal backslash
        # Gray color: \033[90m (same as ADDITIONS color)
        esc = '\x1b'
        backslash = '\\'
        gray = '\033[90m'  # Gray color
        reset = '\033[0m'   # Reset color
        # Wrap the CPE string in gray color within the hyperlink
        return f"{esc}]8;;{cve_url}{esc}{backslash}{gray}{cpe_string}{reset}{esc}]8;;{esc}{backslash}"
    
    def _display_category(self, category_name, technologies):
        """
        Display a single category with its technologies.
        
        Args:
            category_name: Name of the category to display.
            technologies: List of technology dictionaries for this category.
        """
        ptprint(f"{category_name}", "INFO", True, colortext=True, indent=4)
        
        if not technologies:
            ptprint("-", "TEXT", not self.args.json, indent=8)
        else:
            for tech in technologies:
                tech_display = tech["name"]
                if tech["version"]:
                    tech_display += f" {tech['version']}"
                elif tech.get("version_min") and tech.get("version_max"):
                    # (min - max))
                    tech_display += f" {tech['version_min']} - {tech['version_max']}"
                elif tech.get("version_min") and not tech.get("version_max"):
                    # (min+)
                    tech_display += f" {tech['version_min']}+"
                elif tech.get("version_max") and not tech.get("version_min"):
                    # (< max)
                    tech_display += f" < {tech['version_max']}"

                tech_display += f" ({tech['probability']}%)"

                # In verbose mode, show duplicates (less specific versions) as ADDITIONS
                is_duplicate = tech.get("is_duplicate", False)
                if is_duplicate and self.args.verbose:
                    ptprint(f"{tech_display}", "ADDITIONS", not self.args.json, indent=8, colortext=True, end=" ")
                else:
                    ptprint(f"{tech_display}", "TEXT", not self.args.json, indent=8, end=" ")
                
                product_id = tech.get("product_id")
                if product_id:
                    # For version ranges, use wildcard in CPE
                    if tech.get("version_min") or tech.get("version_max"):
                        version_for_cpe = None  # Will use * in CPE
                    else:
                        version_for_cpe = tech.get("version")
                    cpe_string = self.product_manager.generate_cpe_string(product_id, version_for_cpe)
                    if cpe_string:
                        # Get CVE details URL from product
                        product = self.product_manager.get_product_by_id(product_id)
                        cve_url = product.get("cve_details_url") if product else None
                        
                        # Print CPE as clickable link if CVE URL is available and not null
                        # If URL is null, print CPE as plain text
                        # Use direct stdout write to preserve ANSI escape codes
                        if cve_url is not None and cve_url and not self.args.json:
                            formatted_cpe = self._format_cpe_as_link(cpe_string, cve_url)
                            # Debug: Uncomment the next line to see the raw escape sequence
                            # print(f"DEBUG: Link repr = {repr(formatted_cpe)}", file=sys.stderr)
                            sys.stdout.write(formatted_cpe + "\n")
                            sys.stdout.flush()
                        else:
                            # Print CPE as plain text when URL is null or not available
                            ptprint(f"{cpe_string}", "ADDITIONS", not self.args.json, colortext=True)
                    else:
                        ptprint(" ", "TEXT", not self.args.json)
                else:
                    ptprint(" ", "TEXT", not self.args.json)
    
    def _generate_json_output(self):
        """
        Generate structured JSON output with nodes and properties.
        
        Creates a comprehensive JSON structure containing:
        - Individual technology nodes with metadata
        - Global properties mapping
        - Vulnerability list
        - Status and configuration information
        
        Returns:
            None
        """
        tests = getattr(self.args, "tests", None) or []
        if tests and set(tests) == {"author"}:
            author_props = self._collect_author_properties()
            json_output = {
                "satid": "",
                "guid": "",
                "status": "finished",
                "message": "",
                "results": {
                    "log": request_log.render(),
                    "nodes": [],
                    "properties": author_props,
                    "vulnerabilities": self._get_vulnerabilities()
                }
            }
            print(json.dumps(json_output, indent=2))
            return
        
        json_output = {
            "satid": "",
            "guid": "",
            "status": "finished",
            "message": "",
            "results": {
                "log": request_log.render(),
                "nodes": self._create_nodes(),
                "properties": storage.get_properties(),
                "vulnerabilities": self._get_vulnerabilities()
            }
        }
        
        print(json.dumps(json_output, indent=2))
    
    def _collect_author_properties(self) -> dict:
        """
        Collect author-related properties from storage for AUTHOR test JSON output.
        
        Returns:
            dict with keys:
              - 'author' (str): aggregated author-related value composed from found meta tags
              - 'description' (str): concise description indicating which meta tags were used and their values
            Returns empty dict if nothing was found.
        """
        records = storage.get_all_records()
        author_records = [
            r for r in records
            if isinstance(r.get("module"), str) and "author" in r.get("module").lower()
        ]
        if not author_records:
            return {}
        
        tag_to_values: dict[str, list[str]] = {}
        for r in author_records:
            desc = r.get("description") or ""
            tech = r.get("technology") or ""
            meta_name = None
            marker = "Meta tag '"
            if marker in desc:
                try:
                    part = desc.split(marker, 1)[1]
                    meta_name = part.split("':", 1)[0]
                except Exception:
                    meta_name = None
            if not meta_name:
                tech_type = (r.get("technology_type") or "").lower()
                if "reply-to" in tech_type:
                    meta_name = "reply-to"
                elif "web author" in tech_type:
                    meta_name = "web-author"
                else:
                    meta_name = "author"
            tag_to_values.setdefault(meta_name, []).append(tech)
        
        name_tag_order = ["author", "autor", "web-author", "web_author"]
        reply_tag_name = "reply-to"
        
        name_values: list[str] = []
        for tag in name_tag_order:
            if tag in tag_to_values:
                name_values.extend(tag_to_values[tag])
        
        reply_values: list[str] = tag_to_values.get(reply_tag_name, [])
        
        author_agg = ""
        if name_values:
            author_agg = "; ".join(name_values)
        if reply_values:
            if author_agg:
                author_agg = f"{author_agg}, {', '.join(reply_values)}"
            else:
                author_agg = ", ".join(reply_values)
        
        names_part_list: list[str] = []
        names_group = [t for t in name_tag_order if t in tag_to_values]
        if names_group:
            names_part_list.append("/".join(names_group))
        if reply_values:
            names_part_list.append(reply_tag_name)
        names_part = ", ".join(names_part_list) if names_part_list else "author"
        
        all_values: list[str] = []
        for t in names_group:
            all_values.extend(tag_to_values[t])
        all_values.extend(reply_values)
        values_part = ", ".join(all_values)
        
        description = f"Meta tag '{names_part}': [{values_part}]"
        
        return {
            "author": author_agg,
            "description": description
        }
    
    def _create_nodes(self):
        """
        Create technology nodes for JSON output.
        
        Converts stored technology data into structured node objects
        with unique identifiers, properties, and metadata.
        
        Returns:
            List of node dictionaries for JSON output.
        """
        nodes = []
        technologies = storage.get_technologies_with_version()
        
        for tech_info in technologies:
            technology = tech_info["technology"]
            version = tech_info["version"]
            product_id = tech_info.get("product_id")
            
            data = storage.get_data_for_technology(technology, version, product_id)
            
            if not data:
                continue
            
            node = self._create_single_node(technology, version, data)
            nodes.append(node)
        
        return nodes
    
    def _create_single_node(self, technology, version, data):
        """
        Create a single technology node.
        
        Args:
            technology: Technology name string.
            version: Version string or None.
            data: Technology data dictionary from storage.
            
        Returns:
            Dictionary representing a single technology node.
        """
        node_key = str(uuid.uuid4())
                
        description = self._create_node_description(data)
        
        # Get product_id from data if available
        product_id = data.get("product_id")
        
        # Get vendor if product_id is available
        vendor = ""
        if product_id:
            product = self.product_manager.get_product_by_id(product_id)
            if product:
                vendor = product.get("vendor", "")
        
        node = {
            "type": "software",
            "key": node_key,
            "parent": None,
            "parentType": None,
            "properties": {
                "software_type": self._map_software_type(data.get("technology_type"), product_id),
                "name": technology,
                "version": version or "",
                "vendor": vendor,
                "description": description
            },
            "vulnerabilities": []
        }
        
        cpe = self._get_node_cpe(product_id, version)
        if cpe:
            node["properties"]["cpe"] = cpe
        
        return node
    
    def _get_node_cpe(self, product_id, version):
        """
        Get CPE string for a node with known vendor, product and version.
        
        Args:
            product_id: Product ID or None.
            version: Version string or None.
            
        Returns:
            CPE 2.3 string, or None if vendor, product or exact version is not known.
        """
        product = self.product_manager.get_product_by_id(product_id) if product_id else None
        if not product or not version:
            return None
        
        product_names = product.get("products") or [None]
        if product.get("vendor") in (None, "", "x") or product_names[0] in (None, "", "x"):
            return None
        
        cpe = self.product_manager.generate_cpe_string(product_id, version)
        if not cpe or cpe.split(":")[5] == "*":
            return None
        return cpe
    
    def _map_software_type(self, technology_type, product_id=None):
        """
        Map technology type to software type for JSON output.
        
        If product_id is provided, uses the product manager to get the
        json_code from the category definition. Otherwise falls back to
        legacy mapping for backward compatibility.
        
        Args:
            technology_type: Technology type from storage (legacy).
            product_id: Optional product ID to lookup category json_code.
            
        Returns:
            String representing the mapped software type.
        """
        # If product_id is provided, use product_manager
        if product_id:
            product = self.product_manager.get_product_by_id(product_id)
            if product:
                category_id = product.get('category_id')
                if category_id:
                    return self.product_manager.get_category_json_code(category_id)
        
        # Legacy mapping for backward compatibility
        mapping = {
            "Os": "softwareTypeOs",
            "Operating System": "softwareTypeOs",
            "WebServer": "softwareTypeWebServer",
            "Web Server": "softwareTypeWebServer",
            "WebApp": "softwareTypeWebApp",
            "Web Application": "softwareTypeWebApp",
            "Interpret": "softwareTypeInterpreter",
            "Programming Language": "softwareTypeInterpreter",
            "BackendFramework": "softwareTypeFramework",
            "Backend Framework": "softwareTypeFramework",
            "FrontendFramework": "softwareTypeFramework",
            "Frontend Framework": "softwareTypeFramework",
            "Database": "softwareTypeDatabase",
            "Plugin": "softwareTypePlugin",
            "Application Server": "softwareTypeAppServer",
            "Load Balancer": "softwareTypeLoadBalancer",
            "Load Balancer / Proxy": "softwareTypeLoadBalancer",
            "CDN / WAF": "softwareTypeCDN",
            "Development Stack": "softwareTypeStack",
            "Security / Cryptography": "softwareTypeSecurity"
        }
        return mapping.get(technology_type, "softwareTypeOther")
    
    def _create_node_description(self, data):
        """
        Create description text for a node.
        
        Args:
            data: Technology data dictionary from storage.
            
        Returns:
            String description combining available information.
        """
        descriptions = data.get("descriptions", [])
        modules = data.get("modules", [])
        
        parts = []
        
        if descriptions:
            parts.extend(descriptions[:2])  # Limit to first 2 descriptions
        
        return "; ".join(parts) if parts else ""
    
    def _get_vulnerabilities(self):
        """
        Get list of vulnerability identifiers for JSON output.
        
        Each entry carries "poc" (the evidence marked by the tests that
        reported the code) when there is any.

        Returns:
            List of dictionaries containing vulnerability codes.
        """
        result = []
        for vuln in storage.get_vulnerabilities():
            entry = {"vulnCode": vuln}
            poc = request_log.get_poc(vuln)
            if poc:
                entry["poc"] = poc
            result.append(entry)
        return result
    
    def _calculate_probability(self, data, category_name=None):
        """
        Calculate probability percentage for a technology.
        
        For categories other than "Other", computes probability based on the 
        technology's probability sum divided by the total count of all technologies 
        in the same category.
        
        For "Other" category, uses the original calculation (average of individual probabilities).
        
        Args:
            data: Technology data dictionary containing count and probability_sum.
            category_name: Name of the category this technology belongs to.
            
        Returns:
            Integer representing the probability percentage (0-100).
        """
        count = data.get("count", 0)
        probability_sum = data.get("probability_sum", 0)
        
        if count == 0:
            return 0
        
        if category_name == "Other":
            average_probability = probability_sum / count
            return max(0, min(100, int(round(average_probability))))
        
        if category_name:
            category_total_count = self._get_category_total_count(category_name)
            if category_total_count > 0:
                category_probability = probability_sum / category_total_count
                return max(0, min(100, int(round(category_probability))))
        
        average_probability = probability_sum / count
        return max(0, min(100, int(round(average_probability))))

    def _get_category_total_count(self, category_name):
        """
        Get total count of all technologies in a specific category.
        
        Args:
            category_name: Name of the category to count technologies for.
            
        Returns:
            Integer representing total count of all technologies in the category.
        """
        total_count = 0
        technologies = storage.get_technologies_with_version()
        
        for tech_info in technologies:
            technology = tech_info["technology"]
            version = tech_info["version"]
            product_id = tech_info.get("product_id")
            
            data = storage.get_data_for_technology(technology, version, product_id)
            
            if not data:
                continue
            
            technology_type = data.get("technology_type")
            tech_category = self._find_category(technology_type)
            
            if tech_category == category_name:
                total_count += data.get("count", 0)
        
        return total_count
    
    def _format_technology_display(self, technology, version, technology_type):
        """
        Format technology name for display output.
        
        Args:
            technology: Technology name string.
            version: Version string or None.
            technology_type: Type of technology for display formatting.
            
        Returns:
            Formatted string for display output.
        """
        display_name = technology
        
        if version:
            display_name += f" {version}"
        
        if technology_type:
            type_display = self._format_type_display(technology_type)
            display_name += f" [{type_display}]"
        
        return display_name
    
    def _format_type_display(self, technology_type):
        """
        Format technology type for display.
        
        Args:
            technology_type: Technology type string from storage.
            
        Returns:
            Human-readable type string for display.
        """
        display_mapping = {
            "Os": "OS",
            "WebServer": "Webserver", 
            "WebApp": "WebApp",
            "Interpret": "Interpreter",
            "BackendFramework": "Backend Framework",
            "FrontendFramework": "Frontend Framework"
        }
        return display_mapping.get(technology_type, technology_type)
