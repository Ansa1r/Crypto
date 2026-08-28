from __future__ import annotations

import re
from collections import deque
from difflib import SequenceMatcher
from typing import Iterable


class SearchService:
    SEARCH_FIELDS = ("title", "username", "url", "notes", "tags")
    FILTER_FIELDS = set(SEARCH_FIELDS) | {"category", "created_at", "updated_at", "version"}

    def __init__(self):
        self._history = deque(maxlen=10)

    def parse(self, query: str):
        query = (query or "").strip()
        field_pattern = re.compile(r'(\w+):"([^"]*)"')
        filters = {}
        for match in field_pattern.finditer(query):
            field = match.group(1).lower()
            if field in self.FILTER_FIELDS:
                filters[field] = match.group(2)
        free_text = field_pattern.sub(" ", query).strip()
        return free_text, filters

    @staticmethod
    def _string(value) -> str:
        if isinstance(value, (list, tuple, set)):
            return " ".join(str(item) for item in value)
        return str(value or "")

    @staticmethod
    def _fuzzy(haystack: str, needle: str) -> bool:
        haystack = haystack.casefold()
        needle = needle.casefold()
        if not needle:
            return True
        if needle in haystack:
            return True
        for token in re.findall(r"[\w@.\-:/]+", haystack):
            if SequenceMatcher(None, token, needle).ratio() >= 0.76:
                return True
        return SequenceMatcher(None, haystack, needle).ratio() >= 0.72

    def search(self, entries: Iterable[dict], query: str, category: str | None = None,
               tag: str | None = None, date_from: str | None = None, date_to: str | None = None,
               strength_min: int | None = None) -> list[dict]:
        query = (query or "").strip()
        if query:
            if not self._history or self._history[-1] != query:
                self._history.append(query)
        free_text, filters = self.parse(query)
        result = []
        for entry in entries:
            if any(not self._fuzzy(self._string(entry.get(field)), value) for field, value in filters.items()):
                continue
            if free_text and not any(self._fuzzy(self._string(entry.get(field)), free_text) for field in self.SEARCH_FIELDS):
                continue
            if category and self._string(entry.get("category")).casefold() != category.casefold():
                continue
            tags_value = self._string(entry.get("tags"))
            if tag and not self._fuzzy(tags_value, tag):
                continue
            updated = self._string(entry.get("updated_at"))
            if date_from and updated < date_from:
                continue
            if date_to and updated > date_to:
                continue
            if strength_min is not None and int(entry.get("password_strength", 0) or 0) < int(strength_min):
                continue
            result.append(entry)
        return result

    def history(self) -> list[str]:
        return list(self._history)
