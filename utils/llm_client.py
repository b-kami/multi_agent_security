"""
Groq API LLM Client Wrapper
============================
Reusable wrapper for all LLM calls in the multi-agent cybersecurity system.
Uses Groq API with LLaMA 3.3-70B model. Handles retries, timeouts, and logging.
"""

import os
import time
import logging
from typing import Optional

import httpx
from dotenv import load_dotenv
from groq import Groq, APIError, RateLimitError, APIConnectionError

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
load_dotenv()

GROQ_API_KEY: str = os.getenv("GROQ_API_KEY", "")
MODEL_NAME: str = "llama-3.3-70b-versatile"
MAX_RETRIES: int = 3
RETRY_DELAY_BASE: float = 2.0  # exponential back-off base (seconds)
REQUEST_TIMEOUT: float = 120.0  # seconds

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------
logger = logging.getLogger("llm_client")
logger.setLevel(logging.DEBUG)

if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter("[%(asctime)s] %(levelname)s %(name)s: %(message)s")
    )
    logger.addHandler(handler)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def call_llm(
    prompt: str,
    system_prompt: str = "You are a helpful cybersecurity analyst.",
    temperature: float = 0.1,
    max_tokens: int = 4096,
) -> str:
    """Send a prompt to Groq LLaMA 3.3-70B and return the text response.

    Parameters
    ----------
    prompt : str
        The user-facing prompt / question.
    system_prompt : str
        System-level instruction that shapes model behaviour.
    temperature : float
        Sampling temperature (lower = more deterministic).
    max_tokens : int
        Maximum number of tokens in the completion.

    Returns
    -------
    str
        The model's text response, stripped of surrounding whitespace.

    Raises
    ------
    RuntimeError
        If all retry attempts are exhausted.
    """
    if not GROQ_API_KEY:
        raise RuntimeError(
            "GROQ_API_KEY is not set. "
            "Please add it to your .env file or export it as an environment variable."
        )

    # Custom httpx client: disables SSL verification and follows redirects.
    # This handles corporate proxies that intercept TLS or issue 307 redirects.
    # If your network blocks api.groq.com entirely, use a VPN or home network.
    import warnings
    warnings.filterwarnings("ignore", message="Unverified HTTPS request")
    http_client = httpx.Client(verify=False, follow_redirects=True)
    client = Groq(api_key=GROQ_API_KEY, http_client=http_client)

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": prompt},
    ]

    last_error: Optional[Exception] = None

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            logger.debug(
                "LLM call attempt %d/%d  model=%s  temp=%.2f",
                attempt,
                MAX_RETRIES,
                MODEL_NAME,
                temperature,
            )
            logger.debug("System prompt (first 200 chars): %s", system_prompt[:200])
            logger.debug("User prompt   (first 200 chars): %s", prompt[:200])

            response = client.chat.completions.create(
                model=MODEL_NAME,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout=REQUEST_TIMEOUT,
            )

            text: str = response.choices[0].message.content.strip()
            logger.debug("LLM response  (first 200 chars): %s", text[:200])
            return text

        except RateLimitError as exc:
            last_error = exc
            wait = RETRY_DELAY_BASE ** attempt
            logger.warning(
                "Rate-limited on attempt %d. Retrying in %.1fs …", attempt, wait
            )
            time.sleep(wait)

        except APIConnectionError as exc:
            last_error = exc
            wait = RETRY_DELAY_BASE ** attempt
            logger.warning(
                "Connection error on attempt %d: %s. Retrying in %.1fs …",
                attempt,
                exc,
                wait,
            )
            time.sleep(wait)

        except APIError as exc:
            last_error = exc
            logger.error("Groq API error on attempt %d: %s", attempt, exc)
            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY_BASE)
            # Non-retriable server errors still get retried once or twice

    raise RuntimeError(
        f"LLM call failed after {MAX_RETRIES} attempts. Last error: {last_error}"
    )
