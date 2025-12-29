from __future__ import annotations

from typing import Callable, Dict, List, Tuple
from docx import Document


def _iter_paragraphs(doc: Document):
    # Body paragraphs
    for p in doc.paragraphs:
        yield ("body", p)

    # Tables (cells contain paragraphs)
    for ti, table in enumerate(doc.tables):
        for ri, row in enumerate(table.rows):
            for ci, cell in enumerate(row.cells):
                for pi, p in enumerate(cell.paragraphs):
                    yield (f"table[{ti}].row[{ri}].cell[{ci}].p[{pi}]", p)

    # Headers/footers (optional but important for legal docs)
    for si, section in enumerate(doc.sections):
        header = section.header
        for pi, p in enumerate(header.paragraphs):
            yield (f"section[{si}].header.p[{pi}]", p)

        footer = section.footer
        for pi, p in enumerate(footer.paragraphs):
            yield (f"section[{si}].footer.p[{pi}]", p)


def mask_docx(
    in_path: str,
    out_path: str,
    mask_fn: Callable[[str], Tuple[str, List[dict]]],
):
    doc = Document(in_path)
    audit_rows: List[Dict] = []

    for loc, p in _iter_paragraphs(doc):
        txt = p.text
        if not txt or not txt.strip():
            continue

        masked, audit = mask_fn(txt)
        if masked != txt:
            # Replace paragraph content (clear runs)
            p.clear()
            p.add_run(masked)
            audit_rows.append(
                {"location": loc, "matches": audit, "changed": True}
            )

    doc.save(out_path)
    return audit_rows
