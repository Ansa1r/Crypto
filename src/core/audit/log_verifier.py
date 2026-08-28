from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, asdict

from src.core.audit.log_signer import LogSigner


@dataclass
class VerificationResult:
    valid: bool
    checked_entries: int
    first_invalid_sequence: int | None = None
    reason: str | None = None

    def to_dict(self):
        return asdict(self)


class LogVerifier:
    def __init__(self, db_path):
        self.db_path = str(db_path)

    def verify(self, limit: int | None = None) -> VerificationResult:
        from src.database.db import get_connection, init_db
        init_db(self.db_path)
        sql = """
            SELECT * FROM audit_log_archive
            UNION ALL
            SELECT * FROM audit_log
            ORDER BY sequence_number ASC
        """
        with get_connection(self.db_path) as conn:
            rows = conn.execute(sql).fetchall()
        if limit is not None and len(rows) > int(limit):
            rows = rows[-int(limit):]
        previous_hash = None
        checked = 0
        for index, row in enumerate(rows):
            sequence = int(row["sequence_number"])
            try:
                canonical = bytes(row["entry_data"])
                data = json.loads(canonical.decode("utf-8"))
                calculated = hashlib.sha256(canonical).hexdigest()
                if calculated != row["entry_hash"]:
                    return VerificationResult(False, checked, sequence, "entry hash mismatch")
                expected_previous = data.get("previous_hash")
                if index > 0 and previous_hash != expected_previous:
                    return VerificationResult(False, checked, sequence, "hash chain mismatch")
                if index == 0 and limit is None and expected_previous != "0" * 64:
                    return VerificationResult(False, checked, sequence, "invalid genesis previous hash")
                signed = canonical + b"|" + str(row["entry_hash"]).encode("ascii")
                if not LogSigner.verify(signed, str(row["signature"]), str(row["public_key"])):
                    return VerificationResult(False, checked, sequence, "signature verification failed")
                previous_hash = str(row["entry_hash"])
                checked += 1
            except Exception as exc:
                return VerificationResult(False, checked, sequence, f"verification error: {type(exc).__name__}")
        return VerificationResult(True, checked)
