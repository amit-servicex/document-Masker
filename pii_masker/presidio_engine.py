from __future__ import annotations

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider

from .india_recognizers import build_india_legal_recognizers


def build_analyzer(spacy_model: str = "en_core_web_sm") -> AnalyzerEngine:
    """
    Build a Presidio AnalyzerEngine with:
      - spaCy NLP engine (offline)
      - default recognizers + custom India legal/commercial recognizers
    """
    # Configure spaCy as Presidio's NLP backend. :contentReference[oaicite:2]{index=2}
    nlp_configuration = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": spacy_model}],
    }
    provider = NlpEngineProvider(nlp_configuration=nlp_configuration)
    nlp_engine = provider.create_engine()

    registry = RecognizerRegistry()
    registry.load_predefined_recognizers()  # built-in recognizers list :contentReference[oaicite:3]{index=3}

    # Add India-specific recognizers (PAN/Aadhaar/GSTIN/IFSC/UPI etc.)
    for r in build_india_legal_recognizers():
        registry.add_recognizer(r)  # adding recognizers via registry :contentReference[oaicite:4]{index=4}

    analyzer = AnalyzerEngine(
        registry=registry,
        nlp_engine=nlp_engine,
        supported_languages=["en"],
    )
    return analyzer
