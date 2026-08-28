from __future__ import annotations

import json


class BitwardenFormat:
    @staticmethod
    def loads(text: str) -> list[dict]:
        data = json.loads(text)
        items = data.get("items", []) if isinstance(data, dict) else []
        result = []
        for item in items:
            login = item.get("login") or {}
            uris = login.get("uris") or []
            result.append({
                "title": item.get("name", "Untitled"),
                "username": login.get("username", "") or "",
                "password": login.get("password", "") or "",
                "url": (uris[0].get("uri", "") if uris else "") or "",
                "notes": item.get("notes", "") or "",
                "tags": ",".join(item.get("collectionIds") or []),
                "category": "Bitwarden",
            })
        return result

    @staticmethod
    def dumps(entries: list[dict]) -> str:
        items = []
        for entry in entries:
            items.append({
                "type": 1,
                "name": entry.get("title", "Untitled"),
                "notes": entry.get("notes", ""),
                "login": {
                    "username": entry.get("username", ""),
                    "password": entry.get("password", ""),
                    "uris": [{"match": None, "uri": entry.get("url", "")}],
                },
            })
        return json.dumps({"encrypted": False, "folders": [], "items": items}, ensure_ascii=False, indent=2)
