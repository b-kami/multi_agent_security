"""
Log Analyzer Agent
===================
Detects anomalies in server / authentication logs using a multi-stage pipeline:
  1. Log parsing & normalisation (auth.log / CIC-IDS style)
  2. Rule-based detection (brute force, privilege escalation, port scan, DNS anomaly)
  3. In-memory pattern tracking per IP/user
  4. Groq LLaMA 3.3-70B Chain-of-Thought analysis on suspicious sequences

Returns structured JSON:
  {anomalies, tactics, risk_level, explanation, log_refs}
"""

import json
import re
import logging
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from utils.llm_client import call_llm

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logger = logging.getLogger("log_agent")

# ---------------------------------------------------------------------------
# Memory module – simple dict of recent events per IP / user
# ---------------------------------------------------------------------------
_memory: Dict[str, List[Dict[str, Any]]] = defaultdict(list)


def _reset_memory() -> None:
    """Clear the in-memory pattern store (useful between runs)."""
    _memory.clear()


# ---------------------------------------------------------------------------
# Log parsing helpers
# ---------------------------------------------------------------------------
# Pattern: syslog auth.log  –  "Mar 15 10:22:01 server sshd[1234]: Failed password for user from 10.0.0.1 port 22 ssh2"
_AUTH_LOG_RE = re.compile(
    r"(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<service>\S+?)(?:\[\d+\])?:\s+"
    r"(?P<message>.*)"
)

# Sub-patterns for specific actions
_FAILED_AUTH_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE,
)
_ACCEPTED_AUTH_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE,
)
_SUDO_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*.*?COMMAND=(?P<command>.*)", re.IGNORECASE
)
_PORT_SCAN_RE = re.compile(
    r"(?:refused connect|connection (?:reset|closed)|SYN|scan).*?(?P<ip>\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE,
)
_DNS_QUERY_RE = re.compile(
    r"query\[(?P<type>\S+)\]\s+(?P<domain>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE,
)


def _parse_log_entry(line: str) -> Optional[Dict[str, Any]]:
    """Parse a single log line into a structured dict."""
    line = line.strip()
    if not line:
        return None

    match = _AUTH_LOG_RE.match(line)
    if match:
        entry = {
            "raw": line,
            "timestamp": match.group("timestamp"),
            "hostname": match.group("hostname"),
            "service": match.group("service"),
            "message": match.group("message"),
            "action": None,
            "user": None,
            "ip": None,
            "extra": {},
        }
    else:
        # Generic fallback – still store the raw line
        entry = {
            "raw": line,
            "timestamp": None,
            "hostname": None,
            "service": None,
            "message": line,
            "action": None,
            "user": None,
            "ip": None,
            "extra": {},
        }

    msg = entry["message"]

    # Classify the message
    m = _FAILED_AUTH_RE.search(msg)
    if m:
        entry["action"] = "failed_auth"
        entry["user"] = m.group("user")
        entry["ip"] = m.group("ip")
        return entry

    m = _ACCEPTED_AUTH_RE.search(msg)
    if m:
        entry["action"] = "accepted_auth"
        entry["user"] = m.group("user")
        entry["ip"] = m.group("ip")
        return entry

    m = _SUDO_RE.search(msg)
    if m:
        entry["action"] = "sudo_command"
        entry["user"] = m.group("user")
        entry["extra"]["command"] = m.group("command").strip()
        return entry

    m = _PORT_SCAN_RE.search(msg)
    if m:
        entry["action"] = "port_scan_indicator"
        entry["ip"] = m.group("ip")
        return entry

    m = _DNS_QUERY_RE.search(msg)
    if m:
        entry["action"] = "dns_query"
        entry["ip"] = m.group("ip")
        entry["extra"]["query_type"] = m.group("type")
        entry["extra"]["domain"] = m.group("domain")
        return entry

    entry["action"] = "other"
    return entry


def _parse_logs(content: str) -> List[Dict[str, Any]]:
    """Parse multi-line log content into a list of structured entries."""
    entries = []
    for line in content.splitlines():
        parsed = _parse_log_entry(line)
        if parsed:
            entries.append(parsed)
    return entries


# ---------------------------------------------------------------------------
# Rule-based detection
# ---------------------------------------------------------------------------
_BRUTE_FORCE_THRESHOLD = 5
_PORT_SCAN_THRESHOLD = 10
_DNS_ANOMALY_TLD = {".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".cc", ".buzz"}


def _detect_anomalies(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Apply rule-based detection on parsed log entries."""
    anomalies: List[Dict[str, Any]] = []

    # Track counts per IP and per user
    failed_auth_per_ip: Dict[str, List[int]] = defaultdict(list)
    failed_auth_per_user: Dict[str, List[int]] = defaultdict(list)
    port_scan_per_ip: Dict[str, List[int]] = defaultdict(list)
    dns_queries_per_ip: Dict[str, List[Dict]] = defaultdict(list)
    sudo_per_user: Dict[str, List[int]] = defaultdict(list)

    for idx, entry in enumerate(entries):
        action = entry.get("action")
        ip = entry.get("ip")
        user = entry.get("user")

        if action == "failed_auth":
            if ip:
                failed_auth_per_ip[ip].append(idx)
                _memory[f"failed_auth:{ip}"].append(entry)
            if user:
                failed_auth_per_user[user].append(idx)
                _memory[f"failed_auth_user:{user}"].append(entry)

        elif action == "sudo_command":
            if user:
                sudo_per_user[user].append(idx)
                _memory[f"sudo:{user}"].append(entry)

        elif action == "port_scan_indicator":
            if ip:
                port_scan_per_ip[ip].append(idx)

        elif action == "dns_query":
            if ip:
                dns_queries_per_ip[ip].append(entry.get("extra", {}))

    # ---- SSH brute-force ----
    for ip, indices in failed_auth_per_ip.items():
        if len(indices) >= _BRUTE_FORCE_THRESHOLD:
            anomalies.append({
                "type": "ssh_brute_force",
                "severity": "high",
                "source_ip": ip,
                "count": len(indices),
                "log_indices": indices,
                "description": f"IP {ip} has {len(indices)} failed authentication attempts – possible brute-force attack.",
            })

    # ---- Privilege escalation (sudo after failed logins) ----
    for user, sudo_idxs in sudo_per_user.items():
        if user in failed_auth_per_user:
            anomalies.append({
                "type": "privilege_escalation",
                "severity": "critical",
                "user": user,
                "failed_auth_count": len(failed_auth_per_user[user]),
                "sudo_count": len(sudo_idxs),
                "log_indices": failed_auth_per_user[user] + sudo_idxs,
                "description": f"User '{user}' executed sudo commands after {len(failed_auth_per_user[user])} failed login attempts – possible privilege escalation.",
            })

    # ---- Port scanning ----
    for ip, indices in port_scan_per_ip.items():
        if len(indices) >= _PORT_SCAN_THRESHOLD:
            anomalies.append({
                "type": "port_scanning",
                "severity": "medium",
                "source_ip": ip,
                "count": len(indices),
                "log_indices": indices,
                "description": f"IP {ip} triggered {len(indices)} connection-refused / reset events – possible port scan.",
            })

    # ---- Abnormal DNS queries ----
    for ip, queries in dns_queries_per_ip.items():
        suspicious_domains = [
            q.get("domain", "") for q in queries
            if any(q.get("domain", "").endswith(tld) for tld in _DNS_ANOMALY_TLD)
        ]
        if suspicious_domains:
            anomalies.append({
                "type": "abnormal_dns",
                "severity": "medium",
                "source_ip": ip,
                "suspicious_domains": suspicious_domains,
                "description": f"IP {ip} queried {len(suspicious_domains)} domains with suspicious TLDs.",
            })

    return anomalies


# ---------------------------------------------------------------------------
# LLM-assisted deep analysis
# ---------------------------------------------------------------------------
def _build_llm_prompt(
    anomalies: List[Dict[str, Any]],
    entries: List[Dict[str, Any]],
) -> str:
    """Construct a Chain-of-Thought prompt for the LLM."""
    # Include relevant log snippets
    relevant_indices = set()
    for a in anomalies:
        for idx in a.get("log_indices", []):
            relevant_indices.add(idx)
    # Add surrounding context (±2 lines)
    expanded = set()
    for idx in relevant_indices:
        for offset in range(-2, 3):
            if 0 <= idx + offset < len(entries):
                expanded.add(idx + offset)
    relevant_logs = [entries[i]["raw"] for i in sorted(expanded)]

    prompt = (
        "You are a senior SOC analyst. Analyze the following log anomalies and "
        "the surrounding log entries. Think step-by-step (Chain-of-Thought).\n\n"
        "## Detected Anomalies\n"
        f"```json\n{json.dumps(anomalies, indent=2)}\n```\n\n"
        "## Relevant Log Lines\n"
        "```\n" + "\n".join(relevant_logs) + "\n```\n\n"
        "## Instructions\n"
        "1. Identify the likely attack tactics (e.g. reconnaissance, persistence, "
        "lateral movement, credential access, privilege escalation).\n"
        "2. Note any temporal anomalies (unusual hours, rapid sequences).\n"
        "3. Assign a confidence score (0-100) for each tactic.\n"
        "4. Provide a narrative explanation.\n\n"
        "## Required Output\n"
        "Return ONLY valid JSON with these exact keys:\n"
        '{"anomalies": [<list of anomaly summaries>], '
        '"tactics": [{"tactic": "<name>", "confidence": <0-100>, "evidence": "<brief>"}], '
        '"risk_level": "critical|high|medium|low", '
        '"explanation": "<detailed narrative>", '
        '"log_refs": [<relevant line indices>]}'
    )
    return prompt


# ---------------------------------------------------------------------------
# Main Agent class
# ---------------------------------------------------------------------------
class LogAnalyzerAgent:
    """Log anomaly detection agent with rule-based + LLM pipeline."""

    SYSTEM_PROMPT = (
        "You are an expert SOC analyst specializing in log analysis and intrusion detection. "
        "Use Chain-of-Thought reasoning to identify attack patterns, assign risk levels, "
        "and provide actionable recommendations."
    )

    def analyze(self, log_content: str) -> Dict[str, Any]:
        """Run the full log analysis pipeline.

        Parameters
        ----------
        log_content : str
            Raw log text (auth.log format or similar).

        Returns
        -------
        dict
            Structured result with keys:
            anomalies, tactics, risk_level, explanation, log_refs.
        """
        logger.info("Starting log analysis …")
        _reset_memory()

        # Step 1 – Parse
        entries = _parse_logs(log_content)
        logger.info("Parsed %d log entries.", len(entries))

        if not entries:
            return {
                "anomalies": [],
                "tactics": [],
                "risk_level": "low",
                "explanation": "No log entries could be parsed from the provided input.",
                "log_refs": [],
            }

        # Step 2 – Rule-based detection
        anomalies = _detect_anomalies(entries)
        logger.info("Rule engine found %d anomalies.", len(anomalies))

        if not anomalies:
            return {
                "anomalies": [],
                "tactics": [],
                "risk_level": "low",
                "explanation": "No anomalies detected in the provided log data.",
                "log_refs": [],
            }

        # Step 3 – LLM deep analysis
        prompt = _build_llm_prompt(anomalies, entries)

        try:
            llm_response = call_llm(prompt, system_prompt=self.SYSTEM_PROMPT)
            result = self._parse_llm_response(llm_response)
        except Exception as exc:
            logger.error("LLM analysis failed: %s", exc)
            # Fallback: use rule-based results only
            max_sev = "low"
            for a in anomalies:
                if a["severity"] == "critical":
                    max_sev = "critical"
                    break
                if a["severity"] == "high":
                    max_sev = "high"

            result = {
                "anomalies": [a["description"] for a in anomalies],
                "tactics": [],
                "risk_level": max_sev,
                "explanation": "LLM unavailable – rule-based results only.",
                "log_refs": [],
            }

        # Attach metadata
        result["_metadata"] = {
            "total_entries_parsed": len(entries),
            "rule_based_anomalies": anomalies,
            "memory_snapshot": {k: len(v) for k, v in _memory.items()},
        }

        logger.info("Log analysis complete – risk_level: %s", result.get("risk_level"))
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
            "anomalies": [],
            "tactics": [],
            "risk_level": "medium",
            "explanation": response,
            "log_refs": [],
        }
