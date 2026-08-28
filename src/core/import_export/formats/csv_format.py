from __future__ import annotations

import csv
import io


class CSVFormat:
    FIELDS = ["title", "username", "password", "url", "notes", "tags", "category"]

    @classmethod
    def dumps(cls, entries: list[dict]) -> str:
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=cls.FIELDS, extrasaction="ignore", quoting=csv.QUOTE_MINIMAL)
        writer.writeheader()
        for entry in entries:
            writer.writerow({key: entry.get(key, "") for key in cls.FIELDS})
        return output.getvalue()

    @classmethod
    def loads(cls, text: str) -> list[dict]:
        sample = text[:4096]
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(io.StringIO(text), dialect=dialect)
        result = []
        for row in reader:
            normalized = {str(k or "").strip().lower(): (v or "") for k, v in row.items()}
            result.append({key: normalized.get(key, "") for key in cls.FIELDS})
        return result
