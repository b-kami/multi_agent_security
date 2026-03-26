"""
Recommendation System – Cross-Context Correlation
===================================================
Correlates outputs from all three agents (Email, Log, IP) to detect
coordinated attack patterns. Uses entity extraction, temporal correlation,
and LLM-powered threat narrative generation.

Returns:
  {correlation_found, confidence, narrative, evidence_traces,
   recommendations, priority_level}
"""

import json
import re
import logging
from typing import Any, Dict, List, Optional

from utils.llm_client import call_llm

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logger = logging.getLogger("recommendation")

# ---------------------------------------------------------------------------
# Entity extraction helpers
# ---------------------------------------------------------------------------
_IP_RE = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s\"'>]+")
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _extract_entities(data: Any) -> Dict[str, set]:
    """Recursively extract IPs, domains, URLs, emails, and CVEs from nested data."""
    entities: Dict[str, set] = {
        "ips": set(),
        "domains": set(),
        "urls": set(),
        "emails": set(),
        "cves": set(),
    }

    def _walk(obj: Any) -> None:
        if isinstance(obj, str):
            entities["ips"].update(_IP_RE.findall(obj))
            entities["domains"].update(_DOMAIN_RE.findall(obj))
            entities["urls"].update(_URL_RE.findall(obj))
            entities["emails"].update(_EMAIL_RE.findall(obj))
            entities["cves"].update(_CVE_RE.findall(obj))
        elif isinstance(obj, dict):
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                _walk(item)

    _walk(data)
    return entities


# ---------------------------------------------------------------------------
# Correlation logic
# ---------------------------------------------------------------------------
def _find_common_entities(
    *entity_sets: Dict[str, set],
) -> Dict[str, set]:
    """Find entities that appear in at least two agent outputs."""
    if len(entity_sets) < 2:
        return {}

    common: Dict[str, set] = {
        "ips": set(),
        "domains": set(),
        "urls": set(),
        "emails": set(),
        "cves": set(),
    }

    for key in common:
        non_empty = [es[key] for es in entity_sets if es.get(key)]
        if len(non_empty) >= 2:
            # Items appearing in ≥2 sets
            from itertools import combinations

            for a, b in combinations(non_empty, 2):
                common[key].update(a & b)

    return common


def _compute_correlation_confidence(common: Dict[str, set]) -> float:
    """Assign a 0-100 confidence based on the volume of shared entities."""
    total = sum(len(v) for v in common.values())
    if total == 0:
        return 0.0
    # Simple scoring: each shared entity adds ~15 points, capped at 100
    return min(100.0, total * 15.0)


def _classify_priority(confidence: float) -> str:
    """Map confidence score to a priority level."""
    if confidence >= 80:
        return "critical"
    if confidence >= 50:
        return "high"
    if confidence >= 25:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# LLM narrative generation
# ---------------------------------------------------------------------------
_SYSTEM_PROMPT = (
    "You are a senior threat intelligence analyst. Synthesise multi-source "
    "cybersecurity findings into a single coherent threat narrative. "
    "Use Chain-of-Thought reasoning."
)


def _build_correlation_prompt(
    agent_results: Dict[str, Any],
    common_entities: Dict[str, set],
    confidence: float,
) -> str:
    """Build a Chain-of-Thought prompt for unified threat narrative."""
    # Serialise sets to lists for JSON
    common_serialisable = {k: sorted(v) for k, v in common_entities.items() if v}

    # Trim agent results to avoid token overflow
    trimmed = {}
    for key, val in agent_results.items():
        s = json.dumps(val, default=str)
        trimmed[key] = json.loads(s[:4000]) if len(s) > 4000 else val

    return (
        "You have received outputs from three cybersecurity agents:\n"
        " - Email Verification Agent\n"
        " - Log Analyzer Agent\n"
        " - IP Range Analyzer Agent\n\n"
        "## Agent Outputs\n"
        f"```json\n{json.dumps(trimmed, indent=2, default=str)}\n```\n\n"
        "## Shared Entities Across Agents\n"
        f"```json\n{json.dumps(common_serialisable, indent=2)}\n```\n\n"
        f"Correlation confidence: {confidence:.1f}/100\n\n"
        "## Instructions\n"
        "Think step-by-step:\n"
        "1. Identify how the shared entities connect the findings across agents.\n"
        "2. Hypothesise the attack chain (e.g. phishing → credential theft → "
        "lateral movement → exploitation).\n"
        "3. Assess the overall threat level.\n"
        "4. Provide prioritised remediation recommendations.\n\n"
        "## Required Output\n"
        "Return ONLY valid JSON with these exact keys:\n"
        '{"correlation_found": true, '
        f'"confidence": {confidence:.1f}, '
        '"narrative": "<unified threat story>", '
        '"evidence_traces": ["<list of evidence items>"], '
        '"recommendations": ["<prioritised actions>"], '
        '"priority_level": "critical|high|medium|low"}'
    )


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------
class RecommendationSystem:
    """Cross-context correlation and unified threat narrative generator."""

    def correlate(self, agent_results: Dict[str, Any]) -> Dict[str, Any]:
        """Correlate outputs from multiple agents.

        Parameters
        ----------
        agent_results : dict
            Keys are agent types ('email', 'log', 'ip') and values are
            the structured JSON outputs from each agent.

        Returns
        -------
        dict
            Final report with keys:
            correlation_found, confidence, narrative, evidence_traces,
            recommendations, priority_level.
        """
        logger.info("Starting cross-context correlation …")

        # Extract entities from each agent's output
        entity_sets: List[Dict[str, set]] = []
        agent_names: List[str] = []

        for name, result in agent_results.items():
            if isinstance(result, dict) and "error" not in result:
                entity_sets.append(_extract_entities(result))
                agent_names.append(name)

        if len(entity_sets) < 2:
            logger.info("Fewer than 2 valid agent outputs – skipping correlation.")
            return {
                "correlation_found": False,
                "confidence": 0.0,
                "narrative": "Insufficient agent outputs for cross-context correlation. Returning isolated reports.",
                "evidence_traces": [],
                "recommendations": [],
                "priority_level": "low",
                "agent_reports": agent_results,
            }

        # Find common entities
        common = _find_common_entities(*entity_sets)
        confidence = _compute_correlation_confidence(common)
        priority = _classify_priority(confidence)

        logger.info(
            "Correlation confidence: %.1f  |  Shared entities: %s",
            confidence,
            {k: len(v) for k, v in common.items()},
        )

        if confidence < 10:
            # No meaningful correlation
            return {
                "correlation_found": False,
                "confidence": confidence,
                "narrative": "No significant shared indicators found across agent reports.",
                "evidence_traces": [],
                "recommendations": ["Review each agent report individually."],
                "priority_level": "low",
                "agent_reports": agent_results,
            }

        # Correlation found → generate unified narrative via LLM
        prompt = _build_correlation_prompt(agent_results, common, confidence)

        try:
            llm_response = call_llm(prompt, system_prompt=_SYSTEM_PROMPT)
            result = self._parse_llm_response(llm_response)
        except Exception as exc:
            logger.error("LLM narrative generation failed: %s", exc)
            common_serialisable = {k: sorted(v) for k, v in common.items() if v}
            result = {
                "correlation_found": True,
                "confidence": confidence,
                "narrative": "LLM unavailable – correlation detected via shared entities.",
                "evidence_traces": [
                    f"{k}: {', '.join(sorted(v))}" for k, v in common.items() if v
                ],
                "recommendations": ["Manually review shared indicators across agent reports."],
                "priority_level": priority,
            }

        # Always attach raw agent reports for reference
        result["agent_reports"] = agent_results
        logger.info("Correlation complete – priority: %s", result.get("priority_level"))
        return result

    # ------------------------------------------------------------------
    @staticmethod
    def _parse_llm_response(response: str) -> Dict[str, Any]:
        """Extract JSON from the LLM response."""
        json_match = re.search(r"\{[\s\S]*\}", response)
        if json_match:
            try:
                return json.loads(json_match.group())
            except json.JSONDecodeError:
                pass
        return {
            "correlation_found": True,
            "confidence": 50.0,
            "narrative": response,
            "evidence_traces": [],
            "recommendations": [],
            "priority_level": "medium",
        }
