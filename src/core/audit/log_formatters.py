from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path


class AuditLogFormatter:
    @staticmethod
    def signed_json(entries: list[dict], metadata: dict | None = None) -> str:
        payload = {
            "cryptosafe_audit_export": True,
            "version": "1.0",
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "metadata": metadata or {},
            "entries": [],
        }
        for entry in entries:
            item = dict(entry)
            if isinstance(item.get("entry_data"), (bytes, bytearray)):
                item["entry_data"] = bytes(item["entry_data"]).decode("utf-8", errors="replace")
            payload["entries"].append(item)
        return json.dumps(payload, ensure_ascii=False, indent=2)

    @staticmethod
    def csv_text(entries: list[dict]) -> str:
        fields = ["sequence_number", "timestamp", "event_type", "severity", "user_id", "source", "entry_id", "details", "entry_hash", "previous_hash"]
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for entry in entries:
            writer.writerow(entry)
        return output.getvalue()

    @staticmethod
    def pdf_bytes(entries: list[dict], title: str = "CryptoSafe Audit Report") -> bytes:
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.pdfgen import canvas
        except Exception as exc:
            raise RuntimeError("reportlab is required for PDF audit export") from exc
        buffer = io.BytesIO()
        pdf = canvas.Canvas(buffer, pagesize=A4)
        width, height = A4
        y = height - 50
        pdf.setTitle(title)
        pdf.drawString(40, y, title)
        y -= 25
        for entry in entries:
            line = f"#{entry.get('sequence_number')} {entry.get('timestamp')} {entry.get('severity')} {entry.get('event_type')}"
            if y < 50:
                pdf.showPage()
                y = height - 50
            pdf.drawString(40, y, line[:110])
            y -= 16
        pdf.save()
        return buffer.getvalue()

    @classmethod
    def write(cls, path, entries: list[dict], format_name: str, metadata: dict | None = None) -> str:
        target = Path(path)
        name = format_name.lower()
        if name == "json":
            target.write_text(cls.signed_json(entries, metadata), encoding="utf-8")
        elif name == "csv":
            target.write_text(cls.csv_text(entries), encoding="utf-8", newline="")
        elif name == "pdf":
            target.write_bytes(cls.pdf_bytes(entries))
        else:
            raise ValueError("Unsupported audit export format")
        return str(target)
