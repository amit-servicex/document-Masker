# Local PII Masking for Indian Legal/Commercial DOCX (Presidio)

## Setup (offline after downloads)
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Download a spaCy English model (choose one)
python -m spacy download en_core_web_sm
# or (better NER quality but bigger)
python -m spacy download en_core_web_lg

## Mask a DOCX
python scripts/mask_docx.py --in "input.docx" --out "sanitized.docx" --audit "audit.json"

## Mask a text file
python scripts/mask_text.py --in "input.txt" --out "sanitized.txt" --audit "audit.json"

## Benchmark (with labeled JSONL)
python scripts/benchmark.py --dataset "dataset.jsonl" --report "report.json"
