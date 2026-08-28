from __future__ import annotations

import csv
import io


class LastPassFormat:
    @staticmethod
    def loads(text: str) -> list[dict]:
        reader = csv.DictReader(io.StringIO(text))
        result = []
        for row in reader:
            result.append({
                "title": row.get("name", "Untitled") or "Untitled",
                "username": row.get("username", "") or "",
                "password": row.get("password", "") or "",
                "url": row.get("url", "") or "",
                "notes": row.get("extra", "") or "",
                "tags": row.get("grouping", "") or "",
                "category": "LastPass",
            })
        return result

    @staticmethod
    def dumps(entries: list[dict]) -> str:
        output = io.StringIO(newline="")
        fields = ["url", "username", "password", "extra", "name", "grouping", "fav"]
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for entry in entries:
            writer.writerow({
                "url": entry.get("url", ""),
                "username": entry.get("username", ""),
                "password": entry.get("password", ""),
                "extra": entry.get("notes", ""),
                "name": entry.get("title", "Untitled"),
                "grouping": entry.get("tags", ""),
                "fav": "0",
            })
        return output.getvalue()
