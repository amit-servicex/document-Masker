from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from presidio_analyzer import AnalyzerEngine, RecognizerResult
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

import re
from typing import Dict
DEFAULT_ENTITIES = [
    "PERSON",
    "ORGANIZATION",
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
    "LOCATION",
    "URL",
    "IP_ADDRESS",
    "DATE_TIME",

    "IN_PAN",
    "IN_TAN",
    "IN_GSTIN",
    "IN_CIN",
    "IN_IEC",
    "IN_MSME_UDYAM",
    "IN_TRADE_LICENSE",

    "IN_IFSC",
    "IN_UPI",
    "IN_PHONE",
    "IN_PINCODE",
    "IN_BANK_ACCOUNT",

    # NEW (post-processing will handle these)
    "IN_ADDRESS_LINE",
    "LEGAL_DEFINED_TERM",
]



@dataclass
class MaskConfig:
    spacy_model: str = "en_core_web_sm"
    entities: Optional[List[str]] = None
    min_score: float = 0.45
    consistent_tokens: bool = True  # same value -> same token within a run


def _stable_token(entity_type: str, value: str, per_type_counter: Dict[str, int], cache: Dict[str, str]) -> str:
    """
    Create stable tokens without storing raw PII in logs.
    Cache key uses a hash of the value.
    """
    h = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    key = f"{entity_type}:{h}"
    if key in cache:
        return cache[key]
    per_type_counter[entity_type] = per_type_counter.get(entity_type, 0) + 1
    token = f"<{entity_type}_{per_type_counter[entity_type]}>"
    cache[key] = token
    return token


def analyze_and_mask_text(
    analyzer: AnalyzerEngine,
    text: str,
    cfg: Optional[MaskConfig] = None,
) -> Tuple[str, List[dict]]:
    """
    Returns:
      - masked text
      - audit list (no raw PII stored)
    """
    cfg = cfg or MaskConfig()
    entities = cfg.entities or DEFAULT_ENTITIES

    results: List[RecognizerResult] = analyzer.analyze(
        text=text,
        language="en",
        entities=entities,
        score_threshold=cfg.min_score,
    )
    results = merge_overlapping_results(results) 
    # Build operators per-entity.
    anonymizer = AnonymizerEngine()

    per_type_counter: Dict[str, int] = {}
    token_cache: Dict[str, str] = {}

    operators: Dict[str, OperatorConfig] = {}
    for r in results:
        et = r.entity_type
        if et not in operators:
            # We'll replace with a token (not redact) so docs remain readable.
            # You can switch to "redact" if you want full redaction.
            operators[et] = OperatorConfig("replace", {"new_value": f"<{et}>"})

    # If consistent_tokens enabled, we need custom per-entity replacement values per match.
    # Presidio anonymizer operators are per entity-type, not per match,
    # so we do a small manual span rewrite for stable tokens.
    if not cfg.consistent_tokens:
        anon_result = anonymizer.anonymize(text=text, analyzer_results=results, operators=operators)
        masked_text = anon_result.text
        audit = [
            {
                "entity_type": r.entity_type,
                "start": r.start,
                "end": r.end,
                "score": r.score,
            }
            for r in results
        ]
        return masked_text, audit

    # Manual span rewrite (right->left) for per-match tokens
    spans = sorted(results, key=lambda x: (x.start, x.end), reverse=True)
    masked_text = text
    audit = []

    for r in spans:
        raw_val = text[r.start:r.end]
        token = _stable_token(r.entity_type, raw_val, per_type_counter, token_cache)

        masked_text = masked_text[: r.start] + token + masked_text[r.end :]

        audit.append(
            {
                "entity_type": r.entity_type,
                "start": r.start,
                "end": r.end,
                "score": r.score,
                "token": token,
            }
        )

    audit.reverse()
     # ✅ POST-PROCESS AFTER PRESIDIO MASKING
    masked_text = mask_registered_office_address(masked_text, per_type_counter)
    masked_text = mask_defined_terms_in_quotes(masked_text, per_type_counter)
    masked_text = mask_defined_terms_general(masked_text, per_type_counter)  # ✅
    return masked_text, audit


from presidio_analyzer import RecognizerResult

ENTITY_PRIORITY = {
    # Highest wins when overlaps happen
    "IN_ADDRESS_LINE": 100,

    "IN_AADHAAR": 95,
    "IN_PAN": 94,
    "IN_TAN": 93,
    "IN_GSTIN": 92,
    "IN_CIN": 91,
    "IN_IEC": 90,
    "IN_MSME_UDYAM": 89,
    "IN_TRADE_LICENSE": 88,

    "IN_IFSC": 80,
    "IN_UPI": 79,
    "IN_BANK_ACCOUNT": 78,
    "IN_PINCODE": 77,
    "IN_PHONE": 76,

    "EMAIL_ADDRESS": 70,
    "PHONE_NUMBER": 69,
    "IP_ADDRESS": 68,
    "URL": 67,

    "PERSON": 60,
    "ORGANIZATION": 59,
    "LOCATION": 58,
    "DATE_TIME": 40,  # keep lower to avoid swallowing PINs etc.
}

def merge_overlapping_results(results: list[RecognizerResult]) -> list[RecognizerResult]:
    """
    Keep best non-overlapping results.
    Best = higher ENTITY_PRIORITY, then higher score, then longer span.
    """
    if not results:
        return []

    def key(r: RecognizerResult):
        pr = ENTITY_PRIORITY.get(r.entity_type, 10)
        length = (r.end - r.start)
        return (r.start, -pr, -r.score, -length)

    # Sort by start asc, but best first at same start
    sorted_rs = sorted(results, key=key)

    kept: list[RecognizerResult] = []
    for r in sorted_rs:
        if not kept:
            kept.append(r)
            continue

        last = kept[-1]
        # overlap if r starts before last ends
        if r.start < last.end:
            # choose winner between last and r
            last_pr = ENTITY_PRIORITY.get(last.entity_type, 10)
            r_pr = ENTITY_PRIORITY.get(r.entity_type, 10)

            def winner(a, b):
                a_pr = ENTITY_PRIORITY.get(a.entity_type, 10)
                b_pr = ENTITY_PRIORITY.get(b.entity_type, 10)
                if a_pr != b_pr:
                    return a if a_pr > b_pr else b
                if a.score != b.score:
                    return a if a.score > b.score else b
                return a if (a.end - a.start) >= (b.end - b.start) else b

            w = winner(last, r)
            kept[-1] = w
        else:
            kept.append(r)

    return kept

import re
from typing import Tuple, Dict

# Keep these common contract-defined words readable (optional)
DEFINED_TERM_ALLOWLIST = {
    "agreement", "party", "parties", "licensee", "licensor", "broadcaster",
    "channel", "subscriber", "term", "territory", "annexure", "schedule",
}

def _stable_counter_token(entity_type: str, per_type_counter: Dict[str, int]) -> str:
    per_type_counter[entity_type] = per_type_counter.get(entity_type, 0) + 1
    return f"<{entity_type}_{per_type_counter[entity_type]}>"

def mask_defined_terms_in_quotes(text: str, per_type_counter: Dict[str, int]) -> str:
    """
    Masks the quoted term in patterns like:
      (hereinafter referred to as “Pen Music”)
    Keeps the quotes intact.
    """
    # Supports “ ” and " "
    pattern = re.compile(
        r'(?is)(hereinafter\s+referred\s+to\s+as\s+)([“"])\s*([^”"\n]{1,60}?)\s*([”"])'
    )

    def repl(m: re.Match) -> str:
        prefix, q1, term, q2 = m.group(1), m.group(2), m.group(3).strip(), m.group(4)
        if term.lower() in DEFINED_TERM_ALLOWLIST:
            return m.group(0)
        tok = _stable_counter_token("LEGAL_DEFINED_TERM", per_type_counter)
        return f"{prefix}{q1}{tok}{q2}"

    return pattern.sub(repl, text)

def mask_registered_office_address(text: str, per_type_counter: dict[str, int]) -> str:
    pattern = re.compile(
        r"(?is)\b("
        r"having\s+its\s+registered\s+office\s+(?:at|is\s+at)|"
        r"registered\s+office\s+(?:at|is\s+at)|"
        r"registered\s+address\s+(?:at|is\s+at)|"
        r"address\s*:"
        r")\b\s*[:\-]?\s*"
        r"([\s\S]{10,1200}?)"
        r"(?=(?:\brepresented\s+by\b|\bthrough\b|\(hereinafter\b|;|$))"
    )

    def repl(m: re.Match) -> str:
        cue = m.group(1)
        tok = _next_token("IN_ADDRESS_LINE", per_type_counter)
        return f"{cue} {tok} "

    return pattern.sub(repl, text)

def mask_defined_terms_general(text: str, per_type_counter: Dict[str, int]) -> str:
    # Matches: the term 'X' / the terms 'X' / expression of the terms 'X' ...
    pattern = re.compile(
        r"(?is)\b("
        r"the\s+term|the\s+terms|expression\s+of\s+the\s+term|expression\s+of\s+the\s+terms"
        r")\b([\s\S]{0,60}?)([“\"'‘])\s*([^”\"'’\n]{1,60}?)\s*([”\"'’])"
    )

    def repl(m: re.Match) -> str:
        lead = m.group(1)
        mid = m.group(2)
        q1 = m.group(3)
        # term = m.group(4)  # you can keep if you want allowlist logic
        q2 = m.group(5)

        tok = _stable_counter_token("LEGAL_DEFINED_TERM", per_type_counter)
        return f"{lead}{mid}{q1}{tok}{q2}"

    return pattern.sub(repl, text)