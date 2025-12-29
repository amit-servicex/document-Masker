import argparse
import json

from pii_masker.presidio_engine import build_analyzer
from pii_masker.mask import MaskConfig, analyze_and_mask_text
from pii_masker.docx_io import mask_docx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", dest="out", required=True)
    ap.add_argument("--audit", dest="audit", default=None)
    ap.add_argument("--spacy-model", dest="spacy_model", default="en_core_web_sm")
    ap.add_argument("--min-score", dest="min_score", type=float, default=0.45)
    args = ap.parse_args()

    analyzer = build_analyzer(spacy_model=args.spacy_model)
    cfg = MaskConfig(spacy_model=args.spacy_model, min_score=args.min_score, consistent_tokens=True)

    def _mask_fn(text: str):
        return analyze_and_mask_text(analyzer, text, cfg)

    audit_rows = mask_docx(args.inp, args.out, _mask_fn)

    if args.audit:
        with open(args.audit, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "input": args.inp,
                    "output": args.out,
                    "spacy_model": args.spacy_model,
                    "min_score": args.min_score,
                    "changed_nodes": len(audit_rows),
                    "details": audit_rows,
                },
                f,
                ensure_ascii=False,
                indent=2,
            )

    print(f"✅ Wrote: {args.out}")
    if args.audit:
        print(f"🧾 Audit: {args.audit}")


if __name__ == "__main__":
    main()
