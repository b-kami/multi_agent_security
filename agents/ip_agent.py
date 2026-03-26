"""
IP Range Analyzer Agent
========================
Scans IP ranges for vulnerabilities using a multi-stage pipeline:
  1. CIDR input validation (ipaddress module)
  2. Nmap scan via python-nmap (open ports & services)
  3. NVD API CVE lookup for discovered services
  4. Groq LLaMA 3.3-70B Chain-of-Thought risk analysis

Returns structured JSON:
  {hosts, cves, risk_summary, recommendations}
"""

import json
import os
import re
import ipaddress
import logging
from typing import Any, Dict, List, Optional

import requests
from dotenv import load_dotenv

from utils.llm_client import call_llm

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
load_dotenv()
NVD_API_KEY: str = os.getenv("NVD_API_KEY", "")
NVD_API_BASE: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_REQUEST_TIMEOUT: int = 30  # seconds

logger = logging.getLogger("ip_agent")

# ---------------------------------------------------------------------------
# Nmap helper – import lazily so the module can be loaded even without nmap
# ---------------------------------------------------------------------------
_nmap_available: Optional[bool] = None


def _check_nmap() -> bool:
    """Check whether python-nmap and the nmap binary are available."""
    global _nmap_available
    if _nmap_available is not None:
        return _nmap_available
    try:
        import nmap  # noqa: F401

        scanner = nmap.PortScanner()
        # Quick version check
        scanner.nmap_version()
        _nmap_available = True
    except Exception:
        _nmap_available = False
        logger.warning(
            "Nmap is not installed or not on PATH. "
            "IP scanning will use a simulated scan."
        )
    return _nmap_available


# ---------------------------------------------------------------------------
# CIDR validation
# ---------------------------------------------------------------------------
def _validate_cidr(cidr: str) -> ipaddress.IPv4Network:
    """Validate and return an IPv4Network from a CIDR string.

    Raises ValueError on invalid input.
    """
    return ipaddress.IPv4Network(cidr.strip(), strict=False)


# ---------------------------------------------------------------------------
# Nmap scanning
# ---------------------------------------------------------------------------
def _run_nmap_scan(cidr: str) -> List[Dict[str, Any]]:
    """Scan the CIDR range with Nmap and return host/port data."""
    if not _check_nmap():
        return _simulated_scan(cidr)

    import nmap

    scanner = nmap.PortScanner()
    logger.info("Running Nmap scan on %s (this may take a while) …", cidr)

    try:
        scanner.scan(hosts=cidr, arguments="-sV -T4 --top-ports 100")
    except nmap.PortScannerError as exc:
        logger.error("Nmap scan failed: %s — falling back to simulated scan.", exc)
        return _simulated_scan(cidr)

    hosts = []
    for host in scanner.all_hosts():
        host_info: Dict[str, Any] = {
            "ip": host,
            "hostname": scanner[host].hostname() or "N/A",
            "state": scanner[host].state(),
            "open_ports": [],
        }
        for proto in scanner[host].all_protocols():
            for port in sorted(scanner[host][proto]):
                port_data = scanner[host][proto][port]
                host_info["open_ports"].append({
                    "port": port,
                    "protocol": proto,
                    "state": port_data.get("state", "unknown"),
                    "service": port_data.get("name", "unknown"),
                    "version": port_data.get("version", ""),
                    "product": port_data.get("product", ""),
                })
        hosts.append(host_info)

    logger.info("Nmap discovered %d hosts.", len(hosts))
    return hosts


def _simulated_scan(cidr: str) -> List[Dict[str, Any]]:
    """Return a simulated scan result for demonstration when Nmap is unavailable."""
    network = ipaddress.IPv4Network(cidr, strict=False)
    sample_hosts = list(network.hosts())[:3]  # Pick first 3 hosts

    demo_services = [
        {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "version": "OpenSSH 8.9", "product": "OpenSSH"},
        {"port": 80, "protocol": "tcp", "state": "open", "service": "http", "version": "2.4.54", "product": "Apache httpd"},
        {"port": 443, "protocol": "tcp", "state": "open", "service": "https", "version": "1.1.1", "product": "OpenSSL"},
        {"port": 3306, "protocol": "tcp", "state": "open", "service": "mysql", "version": "8.0.33", "product": "MySQL"},
        {"port": 8080, "protocol": "tcp", "state": "open", "service": "http-proxy", "version": "9.0.75", "product": "Apache Tomcat"},
    ]

    hosts = []
    for i, ip in enumerate(sample_hosts):
        hosts.append({
            "ip": str(ip),
            "hostname": f"host-{i + 1}.local",
            "state": "up",
            "open_ports": demo_services[: (i % len(demo_services)) + 2],
        })
    return hosts


# ---------------------------------------------------------------------------
# NVD CVE lookup
# ---------------------------------------------------------------------------
def _query_nvd_cves(keyword: str, max_results: int = 5) -> List[Dict[str, Any]]:
    """Query the NVD API for CVEs matching a keyword (product/service name)."""
    cves: List[Dict[str, Any]] = []
    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    params = {
        "keywordSearch": keyword,
        "resultsPerPage": max_results,
    }

    try:
        resp = requests.get(
            NVD_API_BASE, params=params, headers=headers, timeout=NVD_REQUEST_TIMEOUT
        )
        resp.raise_for_status()
        data = resp.json()

        for vuln in data.get("vulnerabilities", []):
            cve_item = vuln.get("cve", {})
            cve_id = cve_item.get("id", "N/A")

            # Description
            descriptions = cve_item.get("descriptions", [])
            desc = next(
                (d["value"] for d in descriptions if d.get("lang") == "en"),
                "No description available.",
            )

            # CVSS v3.1 metrics
            metrics = cve_item.get("metrics", {})
            cvss_data: Dict[str, Any] = {}
            if "cvssMetricV31" in metrics:
                cvss_v31 = metrics["cvssMetricV31"][0]["cvssData"]
                cvss_data = {
                    "base_score": cvss_v31.get("baseScore"),
                    "severity": cvss_v31.get("baseSeverity"),
                    "attack_vector": cvss_v31.get("attackVector"),
                    "exploitability_score": metrics["cvssMetricV31"][0].get(
                        "exploitabilityScore"
                    ),
                }
            elif "cvssMetricV2" in metrics:
                cvss_v2 = metrics["cvssMetricV2"][0]["cvssData"]
                cvss_data = {
                    "base_score": cvss_v2.get("baseScore"),
                    "severity": metrics["cvssMetricV2"][0].get("baseSeverity", "N/A"),
                    "attack_vector": cvss_v2.get("accessVector"),
                    "exploitability_score": metrics["cvssMetricV2"][0].get(
                        "exploitabilityScore"
                    ),
                }

            cves.append({
                "cve_id": cve_id,
                "description": desc[:300],
                "cvss": cvss_data,
            })

    except requests.RequestException as exc:
        logger.warning("NVD API request failed for '%s': %s", keyword, exc)
    except (KeyError, IndexError, ValueError) as exc:
        logger.warning("Failed to parse NVD response for '%s': %s", keyword, exc)

    return cves


def _enrich_hosts_with_cves(hosts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """For each host/service, look up relevant CVEs from NVD."""
    queried_services: Dict[str, List[Dict[str, Any]]] = {}

    for host in hosts:
        for port_info in host.get("open_ports", []):
            product = port_info.get("product", "")
            version = port_info.get("version", "")
            service_name = port_info.get("service", "")
            keyword = f"{product} {version}".strip() if product else service_name

            if not keyword:
                continue

            if keyword not in queried_services:
                logger.info("Querying NVD for '%s' …", keyword)
                queried_services[keyword] = _query_nvd_cves(keyword)

            port_info["cves"] = queried_services[keyword]

    return hosts


# ---------------------------------------------------------------------------
# LLM risk analysis
# ---------------------------------------------------------------------------
def _build_llm_prompt(hosts: List[Dict[str, Any]]) -> str:
    """Construct a Chain-of-Thought prompt for the LLM."""
    # Summarise data (trim to avoid token overflow)
    summary = json.dumps(hosts, indent=2)
    if len(summary) > 8000:
        summary = summary[:8000] + "\n… (truncated)"

    return (
        "You are a senior penetration tester. Analyze the following scan results "
        "and CVE data for a network range. Think step-by-step (Chain-of-Thought).\n\n"
        "## Scan Results & CVEs\n"
        f"```json\n{summary}\n```\n\n"
        "## Instructions\n"
        "1. Prioritise hosts by overall risk.\n"
        "2. Highlight the most critical CVEs and explain exploitability.\n"
        "3. Provide specific remediation advice for each finding.\n"
        "4. Summarise the overall network risk posture.\n\n"
        "## Required Output\n"
        "Return ONLY valid JSON with these exact keys:\n"
        '{"hosts": [{"ip": "<ip>", "risk": "critical|high|medium|low", '
        '"findings": ["<summary>"]}], '
        '"cves": [{"cve_id": "<id>", "severity": "<level>", "impact": "<brief>"}], '
        '"risk_summary": "<overall narrative>", '
        '"recommendations": ["<actionable items>"]}'
    )


# ---------------------------------------------------------------------------
# Main Agent class
# ---------------------------------------------------------------------------
class IPRangeAnalyzerAgent:
    """IP range vulnerability scanning agent."""

    SYSTEM_PROMPT = (
        "You are an expert penetration tester and network security analyst. "
        "Use Chain-of-Thought reasoning to assess network vulnerabilities, "
        "prioritise risks, and provide actionable remediation guidance."
    )

    def analyze(self, cidr_input: str) -> Dict[str, Any]:
        """Run the full IP range analysis pipeline.

        Parameters
        ----------
        cidr_input : str
            IP range in CIDR notation (e.g. '192.168.1.0/24').

        Returns
        -------
        dict
            Structured result with keys:
            hosts, cves, risk_summary, recommendations.
        """
        logger.info("Starting IP range analysis for %s …", cidr_input)

        # Step 1 – Validate CIDR
        try:
            network = _validate_cidr(cidr_input)
        except ValueError as exc:
            return {
                "hosts": [],
                "cves": [],
                "risk_summary": f"Invalid CIDR input: {exc}",
                "recommendations": ["Provide a valid CIDR range (e.g. 192.168.1.0/24)."],
            }

        logger.info("Validated network: %s (%d hosts)", network, network.num_addresses)

        # Step 2 – Nmap scan
        hosts = _run_nmap_scan(str(network))

        if not hosts:
            return {
                "hosts": [],
                "cves": [],
                "risk_summary": "No live hosts discovered in the given range.",
                "recommendations": ["Verify network connectivity and scan range."],
            }

        # Step 3 – CVE enrichment
        hosts = _enrich_hosts_with_cves(hosts)

        # Step 4 – LLM risk analysis
        prompt = _build_llm_prompt(hosts)
        try:
            llm_response = call_llm(prompt, system_prompt=self.SYSTEM_PROMPT)
            result = self._parse_llm_response(llm_response)
        except Exception as exc:
            logger.error("LLM analysis failed: %s", exc)
            # Fallback
            all_cves = []
            for h in hosts:
                for p in h.get("open_ports", []):
                    all_cves.extend(p.get("cves", []))
            result = {
                "hosts": [{"ip": h["ip"], "risk": "medium", "findings": [f"{len(h.get('open_ports', []))} open ports"]} for h in hosts],
                "cves": all_cves[:20],
                "risk_summary": "LLM unavailable – showing raw scan results.",
                "recommendations": ["Review open ports and associated CVEs manually."],
            }

        # Attach metadata
        result["_metadata"] = {
            "network": str(network),
            "total_hosts_scanned": len(hosts),
            "raw_scan": hosts,
        }

        logger.info("IP analysis complete for %s.", cidr_input)
        return result

    # ------------------------------------------------------------------
    @staticmethod
    def _parse_llm_response(response: str) -> Dict[str, Any]:
        """Extract the JSON object from the LLM response text."""
        json_match = re.search(r"\{[\s\S]*\}", response)
        if json_match:
            try:
                return json.loads(json_match.group())
            except json.JSONDecodeError:
                pass
        return {
            "hosts": [],
            "cves": [],
            "risk_summary": response,
            "recommendations": [],
        }
