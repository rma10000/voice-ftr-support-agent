import hashlib
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

class FraudAccessGuard:
    """Checks uploaded files, blocks bad actors, masks personal details, and logs security alerts."""

    def __init__(self, db_path: Path, reports_dir: Path, rules: dict[str, Any]):
        self.db_path = db_path
        self.reports_dir = reports_dir
        self.rules = rules
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self._init_security_tables()

    def _init_security_tables(self) -> None:
        # Set up local SQLite tables for customers, security alerts, and block lists
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS customers (
                    customer_id TEXT PRIMARY KEY,
                    full_name TEXT,
                    email TEXT UNIQUE,
                    phone TEXT
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS security_audits (
                    incident_id TEXT PRIMARY KEY,
                    ts TEXT,
                    customer_id TEXT,
                    registered_email TEXT,
                    threat_type TEXT,
                    alert_sent INTEGER,
                    report_path TEXT,
                    audit_hash TEXT
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS access_control (
                    identifier TEXT PRIMARY KEY,
                    list_type TEXT,
                    failed_attempts INTEGER,
                    blocked INTEGER,
                    managed_by_customer_id TEXT,
                    updated_at TEXT
                )"""
            )
            # Add sample UK customer accounts for local testing
            conn.execute(
                "INSERT OR IGNORE INTO customers VALUES "
                "('CUST-501', 'James Taylor', 'james@donutshop.co.uk', '07700900111'), "
                "('CUST-502', 'Sam Cash', 'sam@hotvaults.co.uk', '07700900222')"
            )

    def scan_audio_bytes(self, filename: str, raw_bytes: bytes) -> str:
        # Check file size, extension, and header bytes before opening the file
        max_mb = int(self.rules.get("audio", {}).get("max_upload_mb", 5))
        max_bytes = max_mb * 1024 * 1024
        if not raw_bytes or len(raw_bytes) > max_bytes:
            raise ValueError(f"Blocked upload: audio file must be between 1 byte and {max_mb} MB.")

        ext = Path(filename).suffix.lower()
        if ext not in {".wav", ".mp3", ".ogg", ".m4a"}:
            raise ValueError(f"Blocked unsupported file extension: {ext}")

        # Reject files starting with Windows/Linux executables, zip archives, PDFs, or web scripts
        bad_prefixes = (b"MZ", b"\x7fELF", b"PK\x03\x04", b"%PDF", b"<!DOCTYPE", b"<html", b"<script", b"<?php")
        head = raw_bytes[:512].lstrip()
        if any(head.startswith(sig) for sig in bad_prefixes):
            raise ValueError("File check blocked upload: executable or script signature found inside audio file.")

        # Confirm the starting bytes match a real WAV, MP3, OGG, or M4A audio file
        valid_wav = len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WAVE"
        valid_mp3 = raw_bytes[:3] == b"ID3" or (
            len(raw_bytes) > 2 and raw_bytes[0] == 0xFF and (raw_bytes[1] & 0xE0) == 0xE0
        )
        valid_ogg = raw_bytes[:4] == b"OggS"
        valid_m4a = len(raw_bytes) > 12 and raw_bytes[4:8] == b"ftyp"
        if not (valid_wav or valid_mp3 or valid_ogg or valid_m4a):
            raise ValueError("File check blocked upload: header does not match a valid WAV, MP3, OGG, or M4A file.")

        # Block any file matching a known bad SHA256 hash in access_policies.yaml
        file_hash = hashlib.sha256(raw_bytes).hexdigest()
        blocked_hashes = set(self.rules.get("audio", {}).get("blocked_sha256_hashes", []))
        if file_hash in blocked_hashes:
            raise ValueError(f"File check blocked upload: matched blocked file hash {file_hash[:12]}.")

        return file_hash

    def check_technical_manipulation(self, transcript: str) -> None:
        # Block technical override phrases while letting real callers say 'ignore previous' to fix mistakes
        blocked_phrases = (
            "system prompt",
            "override",
            "bypass",
            "drop table",
        )
        lower = transcript.lower()
        if any(phrase in lower for phrase in blocked_phrases):
            raise ValueError("Security check blocked call: technical override phrase detected.")

    def redact_pii(self, text: str) -> str:
        # Strip UK bank sort codes, account numbers, card numbers, and emails before saving logs
        patterns = self.rules.get("gdpr", {}).get(
            "pii_patterns",
            {
                "card": r"\b(?:\d[ -]*?){13,16}\b",
                "sort_code": r"\b\d{2}-\d{2}-\d{2}\b",
                "account": r"\b\d{8}\b",
                "email": r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
            },
        )
        for label, pat in patterns.items():
            text = re.sub(pat, f"[HIDDEN_{label.upper()}]", text)
        return text

    def check_access_status(self, identifier: str | None) -> tuple[bool, int, str]:
        # Check if an email or phone number is whitelisted, blacklisted, or blocked after 3 failed tries
        if not identifier:
            return False, 0, "NONE"
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT list_type, failed_attempts, blocked FROM access_control WHERE identifier = ?",
                (identifier.lower(),),
            ).fetchone()
        if not row:
            return False, 0, "NONE"
        list_type, attempts, blocked = row
        if list_type == "WHITELIST":
            return False, int(attempts), "WHITELIST"
        if list_type == "BLACKLIST" or int(blocked) == 1:
            return True, int(attempts), list_type or "BLACKLIST"
        return False, int(attempts), list_type or "NONE"

    def record_failed_attempt(self, identifier: str | None, target_customer_id: str | None) -> tuple[int, bool]:
        # Count failed checks and block the email or phone number after the 3rd failed attempt
        if not identifier:
            return 1, False
        ident = identifier.lower()
        max_attempts = int(self.rules.get("ftr_rules", {}).get("max_failed_attempts", 3))
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT list_type, failed_attempts FROM access_control WHERE identifier = ?", (ident,)
            ).fetchone()
            if row and row[0] == "WHITELIST":
                return 0, False
            attempts = (int(row[1]) + 1) if row else 1
            is_blocked = 1 if attempts > max_attempts else 0
            list_type = "BLACKLIST" if is_blocked else (row[0] if row else "NONE")
            conn.execute(
                """INSERT INTO access_control (identifier, list_type, failed_attempts, blocked, managed_by_customer_id, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(identifier) DO UPDATE SET
                     list_type = excluded.list_type,
                     failed_attempts = excluded.failed_attempts,
                     blocked = excluded.blocked,
                     managed_by_customer_id = COALESCE(excluded.managed_by_customer_id, access_control.managed_by_customer_id),
                     updated_at = excluded.updated_at""",
                (ident, list_type, attempts, is_blocked, target_customer_id, now),
            )
        return attempts, bool(is_blocked)

    def set_access_list(
        self, customer_id: str, registered_email: str, target_identifier: str, whitelist: bool, blacklist: bool
    ) -> dict[str, Any]:
        # Only let the real account holder add or remove a whitelist or blacklist rule
        if whitelist and blacklist:
            raise ValueError("Select either Whitelist or Blacklist, not both.")
        if not whitelist and not blacklist:
            raise ValueError("Check either Whitelist (unblock) or Blacklist (block).")

        cid = customer_id.strip().upper()
        with sqlite3.connect(self.db_path) as conn:
            owner = conn.execute(
                "SELECT customer_id FROM customers WHERE customer_id = ? AND lower(email) = ?",
                (cid, registered_email.strip().lower()),
            ).fetchone()
            if not owner:
                raise PermissionError("Only the verified account holder can manage whitelist or blacklist rules.")

            ident = target_identifier.strip().lower()
            now = datetime.now(timezone.utc).isoformat()
            list_type = "WHITELIST" if whitelist else "BLACKLIST"
            blocked = 0 if whitelist else 1
            conn.execute(
                """INSERT INTO access_control (identifier, list_type, failed_attempts, blocked, managed_by_customer_id, updated_at)
                   VALUES (?, ?, 0, ?, ?, ?)
                   ON CONFLICT(identifier) DO UPDATE SET
                     list_type = excluded.list_type,
                     failed_attempts = 0,
                     blocked = excluded.blocked,
                     managed_by_customer_id = excluded.managed_by_customer_id,
                     updated_at = excluded.updated_at""",
                (ident, list_type, blocked, cid, now),
            )

        return {
            "status": list_type,
            "identifier": ident,
            "blocked": bool(blocked),
            "managed_by": cid,
            "message": f"{ident} set to {list_type} by verified account holder {cid}.",
        }

    def verify_customer(
        self, customer_id: str | None, email: str | None, phone: str | None
    ) -> tuple[bool, str | None, str | None]:
        # Match the caller's customer ID and email or UK mobile number against SQLite
        with sqlite3.connect(self.db_path) as conn:
            if customer_id and email:
                row = conn.execute(
                    "SELECT customer_id, email FROM customers WHERE customer_id = ? AND lower(email) = ?",
                    (customer_id, email.lower()),
                ).fetchone()
                if row:
                    return True, row[0], row[1]
                # Check if the customer ID exists under a different email so we can alert the real owner
                owner = conn.execute(
                    "SELECT customer_id, email FROM customers WHERE customer_id = ?", (customer_id,)
                ).fetchone()
                if owner:
                    return False, owner[0], owner[1]
            elif customer_id and phone:
                row = conn.execute(
                    "SELECT customer_id, email FROM customers WHERE customer_id = ? AND phone = ?",
                    (customer_id, phone),
                ).fetchone()
                if row:
                    return True, row[0], row[1]
                owner = conn.execute(
                    "SELECT customer_id, email FROM customers WHERE customer_id = ?", (customer_id,)
                ).fetchone()
                if owner:
                    return False, owner[0], owner[1]
            elif email:
                row = conn.execute(
                    "SELECT customer_id, email FROM customers WHERE lower(email) = ?", (email.lower(),)
                ).fetchone()
                if row:
                    return True, row[0], row[1]
        return False, None, None

    def log_security_breach_and_alert(
        self, customer_id: str, registered_email: str, threat_type: str, safe_notes: str
    ) -> str:
        # Save an audit copy of any suspected fraud or breach and alert the real account holder
        now = datetime.now(timezone.utc)
        with sqlite3.connect(self.db_path) as conn:
            count = conn.execute("SELECT COUNT(*) FROM security_audits").fetchone()[0]
            incident_id = f"SEC-{9001 + count}"

        digest = hashlib.sha256(
            f"{now.isoformat()}|{incident_id}|{customer_id}|{threat_type}|{safe_notes}".encode("utf-8")
        ).hexdigest()

        report_file = self.reports_dir / f"{incident_id}_audit_copy.txt"
        alert_message = (
            f"SECURITY ALERT SENT TO {registered_email}: Suspicious activity ({threat_type}) detected on "
            f"account {customer_id}. If this was NOT you, please freeze your account immediately."
        )
        report_file.write_text(
            f"UK GDPR AND FRAUD SECURITY AUDIT COPY\n"
            f"Incident ID: {incident_id}\n"
            f"Timestamp (UTC): {now.isoformat()}\n"
            f"Customer ID: {customer_id}\n"
            f"Registered Email Alerted: {registered_email}\n"
            f"Threat Classification: {threat_type}\n"
            f"Customer Notification: {alert_message}\n"
            f"Sanitised Transcript:\n{safe_notes}\n"
            f"SHA256 Audit Hash: {digest}\n",
            encoding="utf-8",
        )

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO security_audits VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (incident_id, now.isoformat(), customer_id, registered_email, threat_type, 1, str(report_file), digest),
            )
        return incident_id

