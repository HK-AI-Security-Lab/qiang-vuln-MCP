from __future__ import annotations

from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    source_md = root / "data" / "input" / "expert_docs" / "demo_web" / "owasp_sql_injection.md"
    target_pdf = root / "data" / "input" / "expert_docs" / "demo_web" / "owasp_sql_injection.pdf"
    target_pdf.parent.mkdir(parents=True, exist_ok=True)

    text = source_md.read_text(encoding="utf-8")

    c = canvas.Canvas(str(target_pdf), pagesize=A4)
    width, height = A4
    text_obj = c.beginText(36, height - 36)
    text_obj.setLeading(14)
    text_obj.setFont("Helvetica", 10)

    for line in text.splitlines():
        safe_line = line.encode("latin-1", "ignore").decode("latin-1")
        if not safe_line:
            text_obj.textLine("")
            continue
        while len(safe_line) > 110:
            text_obj.textLine(safe_line[:110])
            safe_line = safe_line[110:]
            if text_obj.getY() < 50:
                c.drawText(text_obj)
                c.showPage()
                text_obj = c.beginText(36, height - 36)
                text_obj.setLeading(14)
                text_obj.setFont("Helvetica", 10)
        text_obj.textLine(safe_line)
        if text_obj.getY() < 50:
            c.drawText(text_obj)
            c.showPage()
            text_obj = c.beginText(36, height - 36)
            text_obj.setLeading(14)
            text_obj.setFont("Helvetica", 10)

    c.drawText(text_obj)
    c.save()
    print(f"Generated PDF: {target_pdf}")


if __name__ == "__main__":
    main()

