from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


class KeyExchangeService:
    def __init__(self, db_path=None):
        self.db_path = db_path

    @staticmethod
    def generate_rsa_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
        if bits < 2048:
            raise ValueError("RSA key size must be at least 2048 bits")
        private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        private_pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        public_pem = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        return private_pem, public_pem

    @staticmethod
    def generate_ec_keypair() -> tuple[bytes, bytes]:
        private = ec.generate_private_key(ec.SECP256R1())
        private_pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        public_pem = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        return private_pem, public_pem

    @staticmethod
    def fingerprint(public_key_pem: bytes | str) -> str:
        if isinstance(public_key_pem, str):
            public_key_pem = public_key_pem.encode("utf-8")
        key = serialization.load_pem_public_key(public_key_pem)
        der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        digest = hashlib.sha256(der).hexdigest().upper()
        return ":".join(digest[i:i + 4] for i in range(0, len(digest), 4))

    def save_contact(self, name: str, identifier: str, public_key_pem: bytes | str, revoked: bool = False) -> int:
        if not self.db_path:
            raise ValueError("Database path is required")
        if isinstance(public_key_pem, bytes):
            public_key_pem = public_key_pem.decode("ascii")
        fingerprint = self.fingerprint(public_key_pem)
        from src.database.db import get_connection
        with get_connection(self.db_path) as conn:
            cursor = conn.execute(
                "INSERT INTO contacts(name, identifier, public_key, key_fingerprint, revoked, last_used, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (str(name)[:256], str(identifier)[:256], public_key_pem, fingerprint, int(bool(revoked)), datetime.now(timezone.utc).isoformat(), datetime.now(timezone.utc).isoformat()),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def list_contacts(self, include_revoked: bool = False) -> list[dict]:
        if not self.db_path:
            return []
        from src.database.db import get_connection
        sql = "SELECT * FROM contacts" if include_revoked else "SELECT * FROM contacts WHERE revoked = 0"
        with get_connection(self.db_path) as conn:
            rows = conn.execute(sql + " ORDER BY name, created_at DESC").fetchall()
        return [dict(row) for row in rows]

    def revoke_contact_key(self, contact_id: int) -> bool:
        if not self.db_path:
            raise ValueError("Database path is required")
        from src.database.db import get_connection
        with get_connection(self.db_path) as conn:
            cursor = conn.execute("UPDATE contacts SET revoked = 1 WHERE id = ?", (int(contact_id),))
            conn.commit()
            return cursor.rowcount == 1

    def rotate_contact_key(self, contact_id: int, new_public_key_pem: bytes | str) -> int:
        if not self.db_path:
            raise ValueError("Database path is required")
        from src.database.db import get_connection
        with get_connection(self.db_path) as conn:
            old = conn.execute("SELECT name, identifier FROM contacts WHERE id = ?", (int(contact_id),)).fetchone()
        if not old:
            raise ValueError("Contact key not found")
        self.revoke_contact_key(contact_id)
        return self.save_contact(old["name"], old["identifier"] or "", new_public_key_pem, revoked=False)

    @staticmethod
    def make_qr_payload(payload_type: str, data: str, validity_seconds: int = 300) -> str:
        validity = max(30, min(3600, int(validity_seconds)))
        created = datetime.now(timezone.utc)
        envelope = {
            "version": 1,
            "type": str(payload_type)[:64],
            "data": str(data),
            "nonce": base64.b64encode(os.urandom(12)).decode("ascii"),
            "created_at": created.isoformat(),
            "expires_at": (created + timedelta(seconds=validity)).isoformat(),
        }
        canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        envelope["checksum"] = hashlib.sha256(canonical).hexdigest()
        return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))

    @staticmethod
    def parse_qr_payload(payload: str) -> dict:
        envelope = json.loads(payload)
        checksum = envelope.pop("checksum", None)
        canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if checksum != hashlib.sha256(canonical).hexdigest():
            raise ValueError("QR payload checksum mismatch")
        expires = datetime.fromisoformat(envelope["expires_at"])
        if datetime.now(timezone.utc) > expires:
            raise ValueError("QR payload expired")
        envelope["checksum"] = checksum
        return envelope

    @staticmethod
    def chunk_payload(payload: str, max_chunk_bytes: int = 800) -> list[str]:
        raw = payload.encode("utf-8")
        size = max(128, int(max_chunk_bytes))
        total = (len(raw) + size - 1) // size
        group = str(uuid.uuid4())
        chunks = []
        for index in range(total):
            piece = raw[index * size:(index + 1) * size]
            item = {
                "group": group,
                "index": index,
                "total": total,
                "data": base64.b64encode(piece).decode("ascii"),
                "checksum": hashlib.sha256(piece).hexdigest(),
            }
            chunks.append(json.dumps(item, separators=(",", ":")))
        return chunks

    @staticmethod
    def join_chunks(chunks: list[str]) -> str:
        parsed = [json.loads(chunk) for chunk in chunks]
        if not parsed:
            raise ValueError("No QR chunks supplied")
        group = parsed[0]["group"]
        total = int(parsed[0]["total"])
        if len(parsed) != total or any(item["group"] != group or int(item["total"]) != total for item in parsed):
            raise ValueError("Incomplete QR chunk set")
        pieces = []
        for item in sorted(parsed, key=lambda value: int(value["index"])):
            piece = base64.b64decode(item["data"], validate=True)
            if hashlib.sha256(piece).hexdigest() != item["checksum"]:
                raise ValueError("QR chunk checksum mismatch")
            pieces.append(piece)
        return b"".join(pieces).decode("utf-8")


    def consume_qr_payload(self, payload: str) -> dict:
        envelope = self.parse_qr_payload(payload)
        if not self.db_path:
            return envelope
        nonce_hash = hashlib.sha256(str(envelope["nonce"]).encode("utf-8")).hexdigest()
        from src.database.db import get_connection
        with get_connection(self.db_path) as conn:
            existing = conn.execute("SELECT 1 FROM used_share_nonces WHERE nonce_hash = ?", (nonce_hash,)).fetchone()
            if existing:
                raise ValueError("QR payload has already been used")
            conn.execute(
                "INSERT INTO used_share_nonces(nonce_hash, used_at, expires_at) VALUES (?, ?, ?)",
                (nonce_hash, datetime.now(timezone.utc).isoformat(), envelope["expires_at"]),
            )
            conn.execute("DELETE FROM used_share_nonces WHERE expires_at < ?", (datetime.now(timezone.utc).isoformat(),))
            conn.commit()
        return envelope

    @staticmethod
    def scan_qr_camera(camera_index: int = 0, timeout_seconds: int = 30) -> str:
        try:
            import cv2
        except Exception as exc:
            raise RuntimeError("opencv-python is required for camera QR scanning") from exc
        capture = cv2.VideoCapture(int(camera_index))
        if not capture.isOpened():
            capture.release()
            raise RuntimeError("Camera is not available")
        detector = cv2.QRCodeDetector()
        import time
        deadline = time.monotonic() + max(1, min(120, int(timeout_seconds)))
        try:
            while time.monotonic() < deadline:
                ok, frame = capture.read()
                if not ok:
                    continue
                data, points, _ = detector.detectAndDecode(frame)
                if data:
                    return data
        finally:
            capture.release()
        raise TimeoutError("No QR code detected before timeout")

    @staticmethod
    def qr_png(payload: str, error_correction: str = "M") -> bytes:
        import qrcode
        mapping = {
            "L": qrcode.constants.ERROR_CORRECT_L,
            "M": qrcode.constants.ERROR_CORRECT_M,
            "Q": qrcode.constants.ERROR_CORRECT_Q,
            "H": qrcode.constants.ERROR_CORRECT_H,
        }
        qr = qrcode.QRCode(error_correction=mapping.get(error_correction.upper(), qrcode.constants.ERROR_CORRECT_M), box_size=8, border=4)
        qr.add_data(payload)
        qr.make(fit=True)
        image = qr.make_image(fill_color="black", back_color="white")
        buffer = BytesIO()
        image.save(buffer, format="PNG")
        return buffer.getvalue()

    @staticmethod
    def scan_qr_image(path) -> str:
        try:
            import cv2
        except Exception as exc:
            raise RuntimeError("opencv-python is required for QR image scanning") from exc
        image = cv2.imread(str(Path(path)))
        if image is None:
            raise ValueError("Unable to open QR image")
        detector = cv2.QRCodeDetector()
        data, points, _ = detector.detectAndDecode(image)
        if not data:
            raise ValueError("No valid QR code found")
        return data
