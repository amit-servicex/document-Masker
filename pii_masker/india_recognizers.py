from __future__ import annotations

from presidio_analyzer import Pattern, PatternRecognizer

from presidio_analyzer import Pattern, PatternRecognizer

def build_india_legal_recognizers():
    recognizers: list[PatternRecognizer] = []

    # ----------------
    # PAN (already had)
    # ----------------
    recognizers.append(
        PatternRecognizer(
            supported_entity="IN_PAN",
            patterns=[Pattern("in_pan", r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", 0.88)],
            context=["pan", "permanent account", "income tax"],
        )
    )

    # ----------------
    # TAN (Tax Deduction and Collection Account Number)
    # Format: 4 letters + 5 digits + 1 letter
    # Example: DELA12345B
    # ----------------
    recognizers.append(
        PatternRecognizer(
            supported_entity="IN_TAN",
            patterns=[Pattern("in_tan", r"\b[A-Z]{4}[0-9]{5}[A-Z]\b", 0.86)],
            context=["tan", "t.d.s", "tds", "tax deduction", "deductor"],
        )
    )

    # ----------------
    # GSTIN (already had)
    # ----------------
    recognizers.append(
        PatternRecognizer(
            supported_entity="IN_GSTIN",
            patterns=[
                Pattern(
                    "in_gstin",
                    r"\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b",
                    0.88,
                )
            ],
            context=["gst", "gstin", "goods and services tax"],
        )
    )

    # ----------------
    # CIN (Corporate Identification Number) - 21 chars
    # Strict:  L/U + 5 digits + 2 letters + 4 digits + 3 letters + 6 digits
    # Tolerant: allow some real-world typos/variants but still scoped by context
    recognizers.append(
        PatternRecognizer(
            supported_entity="IN_CIN",
            patterns=[
                Pattern(
                    "in_cin_strict",
                    r"\b[LU][0-9]{5}[A-Z]{2}[0-9]{4}[A-Z]{3}[0-9]{6}\b",
                    0.92,
                ),
                # Tolerant: sometimes docs contain 5-6 digits after L/U or 6-8 digit reg due to formatting/typos
                Pattern(
                    "in_cin_tolerant",
                    r"\b[LU][0-9]{5,6}[A-Z]{2}[0-9]{4}[A-Z]{3}[0-9]{6,8}\b",
                    0.86,
                ),
            ],
            context=[
                "cin",
                "corporate identification number",
                "companies act",
                "incorporated",
                "mca",
                "roc",
                "company",
            ],
        )
    )

    # ----------------
    # IEC (Importer Exporter Code)
    # Typically 10 digits
    # ----------------
    recognizers.append(
        PatternRecognizer(
            supported_entity="IN_IEC",
            patterns=[
                Pattern("in_iec_10", r"\b[0-9]{10}\b", 0.55),
            ],
            context=["iec", "importer exporter", "dgft", "export", "import"],
        )
    )

    # ----------------
    # MSME / Udyam Registration Number (URN)
    # Common published format: UDYAM-XX-00-0000000 (state 2 letters, then 2 digits, then 7 digits)
    # There are variants in the wild (spaces, missing hyphens), so include tolerant patterns.
    # ----------------
    recognizers.append(
        PatternRecognizer(
            supported_entity="IN_MSME_UDYAM",
            patterns=[
                Pattern(
                    "in_udyam_strict",
                    r"\bUDYAM-[A-Z]{2}-[0-9]{2}-[0-9]{7}\b",
                    0.88,
                ),
                Pattern(
                    "in_udyam_lenient",
                    r"\bUDYAM[\s\-]?[A-Z]{2}[\s\-]?[0-9]{2}[\s\-]?[0-9]{7}\b",
                    0.82,
                ),
            ],
            context=["msme", "udyam", "udyam registration", "urn", "enterprise", "registration"],
        )
    )

    # ----------------
    # Trade License
    # No single national format, so do context + pattern:
    # "Trade License No: <token>" or "TL No: <token>"
    # We capture the identifier token after the cue.
    # ----------------
    recognizers.append(
        PatternRecognizer(
            supported_entity="IN_TRADE_LICENSE",
            patterns=[
                Pattern(
                    "in_trade_license_after_cue",
                    r"(?im)\b(?:trade\s*licen[cs]e|trade\s*licen[cs]e\s*no\.?|tl\s*no\.?|licen[cs]e\s*no\.?)\s*[:\-]?\s*([A-Z0-9][A-Z0-9\/\-\._]{4,30})\b",
                    0.78,
                )
            ],
            context=["trade license", "municipal", "corporation", "license no", "licence no", "tl no"],
        )
    )
    
    
    recognizers.append(
        PatternRecognizer(
            supported_entity="IN_PINCODE",
            patterns=[
                Pattern("in_pincode_plain", r"\b[1-9][0-9]{5}\b", 0.62),
                Pattern("in_pincode_spaced", r"\b[1-9][0-9]{2}\s[0-9]{3}\b", 0.62),
            ],
            context=["pin", "pincode", "postal", "address", "registered office", "residing at", "r/o", "resident of"],
        )
    )
    
    # ORG names with common suffixes (case-insensitive)
    recognizers.append(
        PatternRecognizer(
            supported_entity="ORGANIZATION",
            patterns=[
                Pattern(
                    "org_suffix_ci",
                    r"(?i)\b[A-Z][A-Za-z0-9&.,'()\- ]{2,90}\s(?:"
                    r"pvt\.?\s*ltd\.?|private\s*limited|"
                    r"ltd\.?|limited|llp|llc|inc\.?|incorporated|"
                    r"corp\.?|corporation|company|co\."
                    r")\b",
                    0.86,
                )
            ],
            context=["agreement", "party", "client", "service provider", "vendor", "supplier", "hereinafter"],
        )
    )
    
    recognizers.append(
    PatternRecognizer(
        supported_entity="IN_ADDRESS_LINE",
        patterns=[
            Pattern(
                "in_address_line_contract",
                r"(?ims)\b("
                r"having\s+its\s+registered\s+office\s+at|"
                r"registered\s+office\s+at|"
                r"registered\s+office\s+is\s+at|"
                r"registered\s+address\s+at|"
                r"address\s*:|"
                r"residing\s+at|resident\s+of|r/o"
                r")\b\s*[:\-]?\s*"
                r"([\s\S]{10,400}?)"
                r"(?=(?:,?\s*represented\s+by\b|,?\s*through\b|;|\.|\n|$))",
                0.88,
            )
        ],
        context=["registered office", "registered address", "address", "residing", "resident"],
    )
)





    # Keep your existing: IFSC, UPI, phone, pincode, bank account, org patterns, PERSON patterns...
    return recognizers
