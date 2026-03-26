"""
Task Dispatcher
================
Routes user input to the appropriate agent based on automatic content detection.
Supports async/parallel task handling and graceful error recovery.
"""

import asyncio
import ipaddress
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from agents.email_agent import EmailVerificationAgent
from agents.log_agent import LogAnalyzerAgent
from agents.ip_agent import IPRangeAnalyzerAgent

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logger = logging.getLogger("dispatcher")

# ---------------------------------------------------------------------------
# Input classification heuristics
# ---------------------------------------------------------------------------
# CIDR pattern: e.g. 192.168.1.0/24 or 10.0.0.0/8
_CIDR_RE = re.compile(
    r"^\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}\s*$"
)

# Log-like patterns
_LOG_INDICATORS = [
    re.compile(r"\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+"),  # syslog
    re.compile(r"Failed password for", re.IGNORECASE),
    re.compile(r"Accepted password for", re.IGNORECASE),
    re.compile(r"sshd\[", re.IGNORECASE),
    re.compile(r"sudo:", re.IGNORECASE),
    re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"),  # ISO timestamp
]

# Email-like patterns
_EMAIL_INDICATORS = [
    re.compile(r"^(From|To|Subject|Date|Reply-To|Return-Path):\s", re.MULTILINE | re.IGNORECASE),
    re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"),
    re.compile(r"(Dear\s+(customer|user|account holder|valued member))", re.IGNORECASE),
    re.compile(r"(verify your account|click here|unusual activity|confirm your identity)", re.IGNORECASE),
]


def classify_input(text: str) -> str:
    """Determine the input type: 'ip', 'log', 'email', or 'unknown'.

    Strategy:
      1. If it matches CIDR exactly, it's an IP scan task.
      2. Score log-indicator hits vs email-indicator hits.
      3. The higher-scoring category wins, with a minimum threshold.
    """
    stripped = text.strip()

    # 1 – Exact CIDR match
    if _CIDR_RE.match(stripped):
        try:
            ipaddress.IPv4Network(stripped, strict=False)
            return "ip"
        except ValueError:
            pass

    # 2 – Score-based classification
    log_score = sum(1 for pat in _LOG_INDICATORS if pat.search(text))
    email_score = sum(1 for pat in _EMAIL_INDICATORS if pat.search(text))

    if log_score >= 2 and log_score > email_score:
        return "log"
    if email_score >= 2 and email_score > log_score:
        return "email"

    # Tie-breakers / single-indicator heuristics
    if log_score >= 1:
        return "log"
    if email_score >= 1:
        return "email"

    return "unknown"


# ---------------------------------------------------------------------------
# Dispatcher class
# ---------------------------------------------------------------------------
class TaskDispatcher:
    """Routes inputs to the correct cybersecurity agent."""

    def __init__(self) -> None:
        self.email_agent = EmailVerificationAgent()
        self.log_agent = LogAnalyzerAgent()
        self.ip_agent = IPRangeAnalyzerAgent()
        self._executor = ThreadPoolExecutor(max_workers=3)

    # ------------------------------------------------------------------
    # Synchronous dispatch
    # ------------------------------------------------------------------
    def dispatch(self, text: str, task_type: Optional[str] = None) -> Dict[str, Any]:
        """Classify + route input to the appropriate agent.

        Parameters
        ----------
        text : str
            Raw user input (email text, log content, or CIDR range).
        task_type : str, optional
            Force a specific task type ('email', 'log', 'ip').  If ``None``,
            the dispatcher auto-detects the type.

        Returns
        -------
        dict
            ``{"task_type": str, "result": <agent output dict>}``
        """
        if task_type is None:
            task_type = classify_input(text)

        logger.info("Dispatching task of type '%s'.", task_type)

        try:
            if task_type == "email":
                result = self.email_agent.analyze(text)
            elif task_type == "log":
                result = self.log_agent.analyze(text)
            elif task_type == "ip":
                result = self.ip_agent.analyze(text)
            else:
                return {
                    "task_type": "unknown",
                    "result": {
                        "error": (
                            "Could not automatically detect the input type. "
                            "Please choose a specific analysis mode."
                        )
                    },
                }
        except Exception as exc:
            logger.error("Agent failed for task_type=%s: %s", task_type, exc)
            return {
                "task_type": task_type,
                "result": {"error": f"Agent error: {exc}"},
            }

        return {"task_type": task_type, "result": result}

    # ------------------------------------------------------------------
    # Async / parallel dispatch
    # ------------------------------------------------------------------
    async def dispatch_multiple(
        self, tasks: List[Tuple[str, str]]
    ) -> List[Dict[str, Any]]:
        """Run multiple analyses in parallel.

        Parameters
        ----------
        tasks : list of (text, task_type) tuples

        Returns
        -------
        list of dispatch result dicts
        """
        loop = asyncio.get_event_loop()
        futures = [
            loop.run_in_executor(self._executor, self.dispatch, text, ttype)
            for text, ttype in tasks
        ]
        return list(await asyncio.gather(*futures))

    def dispatch_full_pipeline(
        self,
        email_text: Optional[str] = None,
        log_content: Optional[str] = None,
        cidr_range: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run all provided analyses and return combined results.

        At least one input must be provided.  Non-``None`` inputs are run
        in parallel via a thread pool.
        """
        tasks: List[Tuple[str, str]] = []
        if email_text:
            tasks.append((email_text, "email"))
        if log_content:
            tasks.append((log_content, "log"))
        if cidr_range:
            tasks.append((cidr_range, "ip"))

        if not tasks:
            return {"error": "No inputs provided for the full pipeline."}

        # Run in parallel
        loop = asyncio.new_event_loop()
        try:
            results = loop.run_until_complete(self.dispatch_multiple(tasks))
        finally:
            loop.close()

        combined: Dict[str, Any] = {}
        for res in results:
            combined[res["task_type"]] = res["result"]

        return combined
