"""
Email Verification Agent
=========================
Detects phishing emails using a multi-layered pipeline:
  1. Metadata & header extraction
  2. RegEx-based suspicious-keyword / brand-spoofing detection
  3. Domain & URL validation (tldextract + dnspython)
  4. FAISS vector similarity against known phishing patterns
  5. Groq LLaMA 3.3-70B semantic analysis (Chain-of-Thought)

Returns structured JSON:
  {verdict, risk_score, explanation, indicators}
"""

import json
import os
import re
import logging
from typing import Any, Dict, List, Optional

import numpy as np
import tldextract
import dns.resolver
import faiss
from sentence_transformers import SentenceTransformer

from utils.llm_client import call_llm

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logger = logging.getLogger("email_agent")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
SUSPICIOUS_KEYWORDS: List[str] = [
    "verify your account",
    "click here immediately",
    "suspend",
    "urgent action required",
    "confirm your identity",
    "unusual activity",
    "reset your password",
    "limited time",
    "act now",
    "your account will be closed",
    "won a prize",
    "congratulations",
    "wire transfer",
    "bitcoin",
    "cryptocurrency",
    "social security",
    "bank account",
    "credit card number",
    "update your payment",
    "expire",
]

SPOOFED_BRANDS: List[str] = [
    "paypal",
    "apple",
    "microsoft",
    "google",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "linkedin",
    "chase",
    "wells fargo",
    "bank of america",
    "citibank",
    "dhl",
    "fedex",
    "ups",
    "irs",
    "dropbox",
]

# Seed phishing patterns for FAISS similarity search
KNOWN_PHISHING_PATTERNS: List[str] = [
    "Dear customer, your account has been compromised. Click here to verify your identity immediately.",
    "URGENT: Your PayPal account will be suspended unless you confirm your details within 24 hours.",
    "Congratulations! You've won a $1,000 Amazon gift card. Claim it now by clicking the link below.",
    "We detected unusual sign-in activity on your Microsoft account. Review recent activity now.",
    "Your Netflix subscription payment failed. Update your billing information to avoid service interruption.",
    "IRS Notice: You are eligible for a tax refund of $3,452.00. Submit your details to receive your refund.",
    "Your Apple ID was used to sign in on a new device. If this wasn't you, reset your password immediately.",
    "ALERT: Unauthorized transaction detected on your bank account. Verify your identity to secure your funds.",
    "You have a pending package from DHL. Pay the $2.99 delivery fee to receive your package.",
    "Hi, I'm a Nigerian prince and I need your help to transfer $10,000,000. You will receive 30% commission.",
]

# ---------------------------------------------------------------------------
# FAISS index (built lazily on first use)
# ---------------------------------------------------------------------------
_embedding_model: Optional[SentenceTransformer] = None
_faiss_index: Optional[faiss.IndexFlatIP] = None
_phishing_embeddings: Optional[np.ndarray] = None

VECTOR_STORE_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "vector_store")


def _get_embedding_model() -> SentenceTransformer:
    """Lazy-load the sentence-transformer model."""
    global _embedding_model
    if _embedding_model is None:
        logger.info("Loading sentence-transformer model …")
        _embedding_model = SentenceTransformer("all-MiniLM-L6-v2")
    return _embedding_model


def _get_faiss_index() -> faiss.IndexFlatIP:
    """Build (or reload) the FAISS index from known phishing patterns."""
    global _faiss_index, _phishing_embeddings

    if _faiss_index is not None:
        return _faiss_index

    model = _get_embedding_model()
    os.makedirs(VECTOR_STORE_DIR, exist_ok=True)
    index_path = os.path.join(VECTOR_STORE_DIR, "phishing_index.faiss")
    embeddings_path = os.path.join(VECTOR_STORE_DIR, "phishing_embeddings.npy")

    if os.path.exists(index_path) and os.path.exists(embeddings_path):
        logger.info("Loading existing FAISS index from %s", index_path)
        _faiss_index = faiss.read_index(index_path)
        _phishing_embeddings = np.load(embeddings_path)
    else:
        logger.info("Building new FAISS index from %d seed patterns …", len(KNOWN_PHISHING_PATTERNS))
        embeddings = model.encode(KNOWN_PHISHING_PATTERNS, normalize_embeddings=True)
        _phishing_embeddings = np.array(embeddings, dtype="float32")
        dim = _phishing_embeddings.shape[1]
        _faiss_index = faiss.IndexFlatIP(dim)  # inner-product (cosine on normalised vecs)
        _faiss_index.add(_phishing_embeddings)
        faiss.write_index(_faiss_index, index_path)
        np.save(embeddings_path, _phishing_embeddings)
        logger.info("FAISS index saved to %s", index_path)

    return _faiss_index


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
def _extract_urls(text: str) -> List[str]:
    """Return all URLs found in the text."""
    return re.findall(r"https?://[^\s\"'>]+", text)


def _extract_sender_domain(text: str) -> Optional[str]:
    """Try to extract the sender's domain from a From: header or email address."""
    match = re.search(r"[Ff]rom:\s*.*?([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})", text)
    if match:
        return match.group(1).split("@")[1]
    # Fall back: any email-looking string
    emails = re.findall(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", text)
    if emails:
        return emails[0].split("@")[1]
    return None


def _extract_headers(text: str) -> Dict[str, str]:
    """Extract common email headers (From, To, Subject, Date, Reply-To)."""
    headers: Dict[str, str] = {}
    for header in ["From", "To", "Subject", "Date", "Reply-To", "Return-Path"]:
        match = re.search(rf"^{header}:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
        if match:
            headers[header] = match.group(1).strip()
    return headers


def _detect_suspicious_keywords(text: str) -> List[str]:
    """Check for suspicious keywords (case-insensitive)."""
    lower_text = text.lower()
    return [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_text]


def _detect_brand_spoofing(text: str) -> List[str]:
    """Check for brand names that may indicate spoofing."""
    lower_text = text.lower()
    return [brand for brand in SPOOFED_BRANDS if brand in lower_text]


def _validate_domain(domain: str) -> Dict[str, Any]:
    """Validate a domain using DNS lookup and tldextract."""
    result: Dict[str, Any] = {"domain": domain, "valid_mx": False, "tld_info": {}}

    # tldextract analysis
    ext = tldextract.extract(domain)
    result["tld_info"] = {
        "subdomain": ext.subdomain,
        "registered_domain": ext.registered_domain,
        "suffix": ext.suffix,
    }

    # MX record lookup
    try:
        mx_records = dns.resolver.resolve(domain, "MX")
        result["valid_mx"] = len(mx_records) > 0
        result["mx_records"] = [str(r.exchange) for r in mx_records]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, Exception):
        result["valid_mx"] = False
        result["mx_records"] = []

    return result


def _validate_urls(urls: List[str]) -> List[Dict[str, Any]]:
    """Analyse each URL with tldextract and flag suspicious traits."""
    results = []
    for url in urls:
        ext = tldextract.extract(url)
        suspicious_flags = []
        if ext.subdomain and len(ext.subdomain) > 20:
            suspicious_flags.append("very_long_subdomain")
        if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url):
            suspicious_flags.append("contains_ip_address")
        if re.search(r"@", url):
            suspicious_flags.append("contains_at_symbol")
        if ext.suffix == "":
            suspicious_flags.append("no_valid_tld")

        results.append({
            "url": url,
            "registered_domain": ext.registered_domain,
            "suffix": ext.suffix,
            "suspicious_flags": suspicious_flags,
        })
    return results


def _faiss_similarity_search(email_text: str, top_k: int = 3) -> List[Dict[str, Any]]:
    """Compare the email against known phishing patterns via FAISS."""
    model = _get_embedding_model()
    index = _get_faiss_index()

    query_emb = model.encode([email_text], normalize_embeddings=True).astype("float32")
    distances, indices = index.search(query_emb, top_k)

    matches = []
    for rank, (dist, idx) in enumerate(zip(distances[0], indices[0])):
        if idx < len(KNOWN_PHISHING_PATTERNS):
            matches.append({
                "rank": rank + 1,
                "similarity": round(float(dist), 4),
                "pattern": KNOWN_PHISHING_PATTERNS[idx],
            })
    return matches


# ---------------------------------------------------------------------------
# Main Agent class
# ---------------------------------------------------------------------------
class EmailVerificationAgent:
    """Phishing detection agent with multi-layered analysis pipeline."""

    SYSTEM_PROMPT = (
        "You are an expert cybersecurity email analyst. "
        "Analyze the following enriched email data and determine whether the email "
        "is a phishing attempt. Use Chain-of-Thought reasoning: think step-by-step "
        "before reaching your final verdict."
    )

    def analyze(self, raw_email: str) -> Dict[str, Any]:
        """Run the full email analysis pipeline.

        Parameters
        ----------
        raw_email : str
            The raw email text (headers + body).

        Returns
        -------
        dict
            Structured result with keys:
            verdict, risk_score, explanation, indicators.
        """
        logger.info("Starting email verification analysis …")

        # Step 1 – Metadata extraction
        headers = _extract_headers(raw_email)
        sender_domain = _extract_sender_domain(raw_email)
        urls = _extract_urls(raw_email)

        # Step 2 – Rule-based detection
        suspicious_keywords = _detect_suspicious_keywords(raw_email)
        spoofed_brands = _detect_brand_spoofing(raw_email)

        # Step 3 – Domain & URL validation
        domain_info = _validate_domain(sender_domain) if sender_domain else {}
        url_analysis = _validate_urls(urls)

        # Step 4 – FAISS similarity search
        similar_phishing = _faiss_similarity_search(raw_email)

        # Step 5 – Build enriched prompt for LLM
        enriched_data = {
            "headers": headers,
            "sender_domain": sender_domain,
            "domain_validation": domain_info,
            "urls_found": urls,
            "url_analysis": url_analysis,
            "suspicious_keywords": suspicious_keywords,
            "spoofed_brands": spoofed_brands,
            "similar_known_phishing": similar_phishing,
            "raw_email_snippet": raw_email[:2000],
        }

        cot_prompt = (
            "Analyze the following email data for phishing indicators.\n\n"
            "## Enriched Data\n"
            f"```json\n{json.dumps(enriched_data, indent=2)}\n```\n\n"
            "## Instructions\n"
            "Think step-by-step:\n"
            "1. Evaluate the sender domain legitimacy.\n"
            "2. Assess each URL for deception (IP-based links, misspelled domains, etc.).\n"
            "3. Consider the suspicious keywords and brand spoofing indicators.\n"
            "4. Review the FAISS similarity matches against known phishing templates.\n"
            "5. Weigh all evidence and assign a risk score from 0 (safe) to 100 (certain phishing).\n\n"
            "## Required Output\n"
            "Return ONLY valid JSON with these exact keys:\n"
            '{"verdict": "phishing|suspicious|safe", '
            '"risk_score": <0-100>, '
            '"explanation": "<detailed reasoning>", '
            '"indicators": ["<list of specific indicators found>"]}'
        )

        # Step 6 – LLM semantic analysis
        try:
            llm_response = call_llm(cot_prompt, system_prompt=self.SYSTEM_PROMPT)
            result = self._parse_llm_response(llm_response)
        except Exception as exc:
            logger.error("LLM analysis failed: %s", exc)
            # Fallback: rule-based verdict
            risk = min(100, len(suspicious_keywords) * 15 + len(spoofed_brands) * 20)
            result = {
                "verdict": "suspicious" if risk > 30 else "safe",
                "risk_score": risk,
                "explanation": f"LLM unavailable – rule-based fallback. Found {len(suspicious_keywords)} suspicious keywords, {len(spoofed_brands)} brand references.",
                "indicators": suspicious_keywords + spoofed_brands,
            }

        # Attach raw analysis artefacts for traceability
        result["_metadata"] = {
            "headers": headers,
            "sender_domain": sender_domain,
            "domain_validation": domain_info,
            "url_analysis": url_analysis,
            "faiss_matches": similar_phishing,
        }

        logger.info("Email analysis complete – verdict: %s", result.get("verdict"))
        return result

    # ------------------------------------------------------------------
    @staticmethod
    def _parse_llm_response(response: str) -> Dict[str, Any]:
        """Extract the JSON object from the LLM response text."""
        # Try to find a JSON block in the response
        json_match = re.search(r"\{[\s\S]*\}", response)
        if json_match:
            try:
                return json.loads(json_match.group())
            except json.JSONDecodeError:
                pass
        # If JSON parsing fails, return the raw text wrapped in the expected format
        return {
            "verdict": "suspicious",
            "risk_score": 50,
            "explanation": response,
            "indicators": [],
        }
