import hashlib, json, re, shutil, sqlite3
import subprocess  # nosec B404
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict
from fraud_control_access.guard import FraudAccessGuard
from voice.plugins import TicketPluginRouter

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    whisper_model: str = "tiny.en"
    enable_live_tts: bool = True
    data_dir: Path = Path("./data")
    rules_path: Path = Path("fraud_control_access/access_policies.yaml")
    ticket_plugin: str = "local"
    ticket_plugin_fallback: str = "local"
    slack_webhook_url: str = ""
    freshservice_domain: str = ""
    freshservice_api_key: str = ""
    zendesk_subdomain: str = ""
    zendesk_email: str = ""
    zendesk_api_token: str = ""
    salesforce_instance_url: str = ""
    salesforce_access_token: str = ""
    salesforce_api_version: str = "v60.0"
    servicenow_instance: str = ""
    servicenow_username: str = ""
    servicenow_password: str = ""

class VoiceFTRAgent:
    """Handles voice and text support calls, file checks, ticket rules, error logs, and helpdesk routing."""

    def __init__(self, settings: Settings | None = None):
        self.cfg = settings or Settings()
        self.audio_dir, self.handoff_dir = self.cfg.data_dir / "audio", self.cfg.data_dir / "human_tickets"
        for d in (self.cfg.data_dir, self.audio_dir, self.handoff_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.db_path = self.cfg.data_dir / "support_desk.db"
        self.rules = yaml.safe_load(self.cfg.rules_path.read_text(encoding="utf-8")) if self.cfg.rules_path.exists() else {}
        self.guard = FraudAccessGuard(self.db_path, self.cfg.data_dir / "security_reports", self.rules)
        self.plugin_router = TicketPluginRouter(self.cfg.ticket_plugin, self.cfg.ticket_plugin_fallback, self.handoff_dir, self.cfg.model_dump())
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        # Set up SQLite tables for orders, tickets, policy FAQs, and human approved error logs
        with self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS orders (order_id TEXT PRIMARY KEY, customer_id TEXT, amount_gbp REAL, delivery_status TEXT);
                CREATE TABLE IF NOT EXISTS tickets (ticket_id TEXT PRIMARY KEY, intent TEXT, status TEXT, priority TEXT, customer_id TEXT, order_id TEXT, amount_gbp REAL, missing_fields TEXT, notes TEXT, spoken_reply TEXT, audit_hash TEXT, retain_until TEXT);
                CREATE TABLE IF NOT EXISTS error_logs (error_id TEXT PRIMARY KEY, ts TEXT, source TEXT, ticket_id TEXT, message TEXT, suggested_fix TEXT, approval_status TEXT, approved_by TEXT);
                CREATE VIRTUAL TABLE IF NOT EXISTS faqs USING fts5(topic, answer);
                INSERT OR IGNORE INTO orders VALUES ('ORD-101', 'CUST-501', 120.00, 'DELIVERED'), ('ORD-102', 'CUST-502', 650.00, 'DELAYED');
            """)
            if conn.execute("SELECT COUNT(*) FROM faqs").fetchone()[0] == 0:
                conn.execute("INSERT INTO faqs VALUES ('refund', 'Refunds under GBP 500 auto process within 24 hours.'), ('delivery', 'Standard UK tracked delivery takes 2 working days.')")

    def log_error(self, source: str, message: str, ticket_id: str | None = None) -> dict[str, str]:
        # Save errors with a plain English fix and wait for human sign off (never auto edits SQLite)
        now, low = datetime.now(timezone.utc).isoformat(), message.lower()
        fix = "Add missing helpdesk keys in .env, then approve retry." if any(k in low for k in ("missing in .env", "token", "webhook")) else ("Ask caller to resend a clean .wav, .mp3, or .txt file." if any(k in low for k in ("file check", "silent", "empty")) else "Review details and approve manual update.")
        with self._conn() as conn:
            eid = f"ERR-{5001 + conn.execute('SELECT COUNT(*) FROM error_logs').fetchone()[0]}"
            conn.execute("INSERT INTO error_logs VALUES (?, ?, ?, ?, ?, ?, 'PENDING_HUMAN_APPROVAL', NULL)", (eid, now, source, ticket_id, message, fix))
        with (self.cfg.data_dir / "error_report.txt").open("a", encoding="utf-8") as fh:
            fh.write(f"[{now}] {eid} ({source}, Ticket: {ticket_id or 'N/A'}): {message} | Fix: {fix} [PENDING_HUMAN_APPROVAL]\n")
        return {"error_id": eid, "message": message, "suggested_fix": fix, "status": "PENDING_HUMAN_APPROVAL"}

    def approve_error_action(self, error_id: str, reviewer_name: str, note: str = "") -> dict[str, Any]:
        # Require human approval before marking an error resolved
        eid = error_id.strip().upper()
        if not eid or not reviewer_name.strip():
            raise ValueError("Error ID and Reviewer Name are required.")
        with self._conn() as conn:
            if not conn.execute("SELECT 1 FROM error_logs WHERE error_id = ?", (eid,)).fetchone():
                raise ValueError(f"Error {eid} not found.")
            approver = f"{reviewer_name.strip()} ({note.strip() or 'Approved'})"
            conn.execute("UPDATE error_logs SET approval_status = 'APPROVED_BY_HUMAN', approved_by = ? WHERE error_id = ?", (approver, eid))
        return {"error_id": eid, "approval_status": "APPROVED_BY_HUMAN", "approved_by": approver}

    def resolve_human_ticket(self, ticket_id: str, agent_name: str, resolution_note: str) -> dict[str, Any]:
        # Allow a Tier 2 human specialist to close an escalated ticket
        tid = ticket_id.strip().upper()
        if not tid or not agent_name.strip() or not resolution_note.strip():
            raise ValueError("Ticket ID, Agent Name, and Resolution Note are required.")
        with self._conn() as conn:
            row = conn.execute("SELECT notes FROM tickets WHERE ticket_id = ?", (tid,)).fetchone()
            if not row:
                raise ValueError(f"Ticket {tid} not found.")
            reply = f"Ticket {tid} closed by {agent_name.strip()}: {resolution_note.strip()}"
            conn.execute("UPDATE tickets SET status = 'HUMAN_RESOLVED', notes = ?, spoken_reply = ? WHERE ticket_id = ?", (f"{row['notes']}\n[Human {agent_name.strip()}]: {resolution_note.strip()}", reply, tid))
        return {"ticket_id": tid, "status": "HUMAN_RESOLVED", "reply": reply}

    def _read_input(self, text: str = "", file_path: Path | None = None) -> str:
        # Check uploaded audio or .txt file is safe and readable before extracting details
        if not file_path:
            if not text.strip():
                raise ValueError("Provide a file or typed message.")
            return text.strip()
        raw = file_path.read_bytes()
        if file_path.suffix.lower() == ".txt":
            if not raw or len(raw) > 1024 * 1024:
                raise ValueError("Text file must be under 1 MB.")
            out = raw.decode("utf-8").strip()
        else:
            self.guard.scan_audio_bytes(file_path.name, raw)
            if text.strip():
                out = text.strip()
            else:
                from faster_whisper import WhisperModel
                segs, _ = WhisperModel(self.cfg.whisper_model, device="cpu", compute_type="int8").transcribe(str(file_path))
                out = " ".join(s.text.strip() for s in segs).strip()
        if len(out.split()) < 2:
            raise ValueError("Uploaded file was silent or empty; no details could be retrieved.")
        return out

    def _extract(self, text: str) -> dict[str, Any]:
        # Pull customer ID, order ID, GBP amount, email, and UK mobile from the message
        m = lambda pat: re.search(pat, text, re.IGNORECASE)
        cust, order, amt, email, phone = m(r"\b(CUST-\d+)\b"), m(r"\b(ORD-\d+)\b"), m(r"(?:£|GBP\s*)([0-9]+(?:\.[0-9]{1,2})?)"), m(r"([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)"), m(r"\b(07\d{9}|\+447\d{9})\b")
        low = text.lower()
        fraud_words = self.rules.get("ftr_rules", {}).get("fraud_keywords", ["fraud", "scam", "stolen", "hacked", "breach", "unauthorised", "unauthorized"])
        intent = "dispute" if any(w in low for w in fraud_words) else ("refund" if "refund" in low else ("status" if "status" in low or "where is" in low else "account"))
        return {"intent": intent, "customer_id": cust.group(1).upper() if cust else None, "email": email.group(1).lower() if email else None, "phone": phone.group(1) if phone else None, "order_id": order.group(1).upper() if order else None, "amount_gbp": float(amt.group(1)) if amt else None}

    async def _speak(self, tag: str, text: str) -> tuple[str | None, float]:
        # Generate UK English audio normalized to minus 16 LUFS when live TTS is enabled
        lufs = float(self.rules.get("audio", {}).get("target_lufs", -16.0))
        if not self.cfg.enable_live_tts:
            return None, lufs
        raw_mp3, out_mp3 = self.audio_dir / f"{tag}_raw.mp3", self.audio_dir / f"{tag}.mp3"
        try:
            import edge_tts
            await edge_tts.Communicate(text, self.rules.get("audio", {}).get("tts_voice", "en-GB-SoniaNeural")).save(str(raw_mp3))
            if shutil.which("ffmpeg"):
                subprocess.run(["ffmpeg", "-y", "-i", str(raw_mp3), "-af", f"loudnorm=I={lufs}:TP=-1.5:LRA=11", str(out_mp3)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # nosec B603, B607
            else:
                shutil.copyfile(raw_mp3, out_mp3)
            return str(out_mp3), lufs
        except Exception:
            return None, lufs

    async def _save_ticket(
        self,
        tid: str,
        intent: str,
        cid: str,
        email: str,
        oid: str | None,
        amt: float | None,
        notes: str,
        is_new: bool,
        plugin_override: str | None,
    ) -> dict[str, Any]:
        # Check mandatory fields, fraud alerts, FTR auto closure, and helpdesk plugin routing
        req_map = self.rules.get(
            "ftr_rules",
            {},
        ).get(
            "mandatory_fields",
            {
                "refund": ["customer_id", "order_id", "amount_gbp"],
                "dispute": ["customer_id", "order_id", "amount_gbp"],
                "status": ["customer_id", "order_id"],
                "account": ["customer_id"],
            },
        )
        vals = {"customer_id": cid, "order_id": oid, "amount_gbp": amt}
        missing = [f for f in req_map.get(intent, ["customer_id"]) if vals.get(f) is None]
        sec_id = (
            self.guard.log_security_breach_and_alert(cid, email, "POTENTIAL_FRAUD_OR_BREACH", notes)
            if intent == "dispute"
            else None
        )
        alert_sent = sec_id is not None

        if missing:
            status = "NEEDS_MORE_INFO"
            priority = "HIGH" if alert_sent else "LOW"
            reply = f"Verified {cid}. Ticket {tid} opened, please provide missing details: {', '.join(missing)}."
        else:
            with self._conn() as conn:
                order = conn.execute("SELECT * FROM orders WHERE order_id = ?", (oid,)).fetchone()
                faq = conn.execute("SELECT answer FROM faqs WHERE faqs MATCH ? LIMIT 1", (intent,)).fetchone()

            max_auto = float(self.rules.get("ftr_rules", {}).get("max_auto_refund_gbp", 500.0))
            if order and order["customer_id"] != cid:
                sec_id = self.guard.log_security_breach_and_alert(cid, email, "CROSS_ACCOUNT_ORDER_PROBE", notes)
                status, priority, alert_sent = "ESCALATED_TO_HUMAN", "CRITICAL", True
                reply = f"Security alert {sec_id} sent to {email}. Ticket {tid} escalated: {oid} does not belong to {cid}."
            elif intent == "dispute":
                status, priority = "ESCALATED_TO_HUMAN", "CRITICAL"
                reply = f"Security report {sec_id} logged and breach alert emailed to {email}. Ticket {tid} queued as CRITICAL."
            elif (oid and not order) or (intent == "refund" and (amt or 0.0) > max_auto):
                status, priority = "ESCALATED_TO_HUMAN", "MEDIUM"
                reply = f"All mandatory details verified. Ticket {tid} escalated to a human specialist."
            else:
                status, priority = "FTR_RESOLVED", "NORMAL"
                hint = faq["answer"] if faq else "Processed under UK support policy."
                reply = f"Resolved on first contact under {tid} for {cid}. {hint}"

        now = datetime.now(timezone.utc)
        digest = hashlib.sha256(f"{now.isoformat()}|{tid}|{status}|{notes}".encode("utf-8")).hexdigest()
        retain = (now + timedelta(days=365 * int(self.rules.get("gdpr", {}).get("retention_years", 6)))).isoformat()
        audio_out, lufs = await self._speak(tid, reply)

        dispatch = None
        if status == "ESCALATED_TO_HUMAN":
            dispatch = self.plugin_router.dispatch(
                {
                    "ticket_id": tid,
                    "intent": intent,
                    "priority": priority,
                    "customer_id": cid,
                    "registered_email": email,
                    "order_id": oid,
                    "amount_gbp": amt,
                    "summary": notes,
                    "audit_hash": digest,
                },
                plugin_override,
            )
            if dispatch.get("fallback_used") and dispatch.get("primary_error"):
                self.log_error("plugin_dispatch", dispatch["primary_error"], ticket_id=tid)

        with self._conn() as conn:
            if is_new:
                conn.execute(
                    "INSERT INTO tickets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (tid, intent, status, priority, cid, oid, amt, json.dumps(missing), notes, reply, digest, retain),
                )
            else:
                conn.execute(
                    "UPDATE tickets SET status=?, priority=?, order_id=?, amount_gbp=?, missing_fields=?, notes=?, spoken_reply=?, audit_hash=? WHERE ticket_id=?",
                    (status, priority, oid, amt, json.dumps(missing), notes, reply, digest, tid),
                )

        return {
            "ticket_id": tid,
            "verified_customer": True,
            "intent": intent,
            "status": status,
            "priority": priority,
            "customer_id": cid,
            "order_id": oid,
            "amount_gbp": amt,
            "missing_fields": missing,
            "security_incident_id": sec_id,
            "customer_alert_sent": alert_sent,
            "blocked": False,
            "plugin_dispatch": dispatch,
            "transcript": notes,
            "spoken_reply": reply,
            "audio_path": audio_out,
            "audio_lufs": lufs,
            "audit_hash": digest,
        }

    async def handle_call(
        self, transcript_text: str = "", audio_path: Path | None = None, plugin_override: str | None = None
    ) -> dict[str, Any]:
        # Process a new incoming call or text upload
        try:
            raw_text = self._read_input(transcript_text, audio_path)
        except Exception as exc:
            if not audio_path:
                raise
            err = self.log_error("file_check", str(exc))
            reply = f"We could not read your file ({err['error_id']}: {exc}). Please resend a clean .wav, .mp3, or .txt file."
            audio_out, lufs = await self._speak("resend", reply)
            return {
                "ticket_id": None,
                "verified_customer": False,
                "status": "NEEDS_VALID_FILE",
                "spoken_reply": reply,
                "audio_path": audio_out,
                "audio_lufs": lufs,
            }

        self.guard.check_technical_manipulation(raw_text)
        ent = self._extract(raw_text)
        safe_text = self.guard.redact_pii(raw_text)
        ident = ent["email"] or ent["phone"]

        is_blocked, prev_tries, list_type = self.guard.check_access_status(ident)
        if is_blocked:
            reply = (
                "As a security precaution, this email or phone number is blocked after exceeding 3 failed "
                "attempts or being blacklisted. Only the account holder can remove this."
            )
            audio_out, lufs = await self._speak("blocked", reply)
            return {
                "ticket_id": None,
                "verified_customer": False,
                "status": "BLOCKED_PRECAUTION",
                "failed_attempts": prev_tries,
                "blocked": True,
                "list_status": list_type,
                "spoken_reply": reply,
                "audio_path": audio_out,
                "audio_lufs": lufs,
            }

        is_real, real_cid, reg_email = self.guard.verify_customer(ent["customer_id"], ent["email"], ent["phone"])
        if not is_real or not real_cid or not reg_email:
            tries, now_blocked = self.guard.record_failed_attempt(ident, real_cid)
            sec_id = (
                self.guard.log_security_breach_and_alert(
                    real_cid, reg_email, "BLOCKED_AFTER_3_FAILED_ATTEMPTS", safe_text
                )
                if (real_cid and reg_email and now_blocked)
                else None
            )
            reply = (
                "We can't handle your request as the information provided is not associated with the account. "
                "Because this exceeds 3 failed attempts, this email or phone number is now blocked as a "
                "precaution and only the account holder can remove this."
                if now_blocked
                else "We can't handle your request as the information provided is not associated with the account, "
                "please try again or provide the correct information."
            )
            audio_out, lufs = await self._speak("unverified", reply)
            return {
                "ticket_id": None,
                "verified_customer": False,
                "status": "BLOCKED_PRECAUTION" if now_blocked else "REJECTED_UNVERIFIED",
                "security_incident_id": sec_id,
                "customer_alert_sent": sec_id is not None,
                "failed_attempts": tries,
                "blocked": now_blocked,
                "spoken_reply": reply,
                "audio_path": audio_out,
                "audio_lufs": lufs,
            }

        with self._conn() as conn:
            tid = f"TKT-{1001 + conn.execute('SELECT COUNT(*) FROM tickets').fetchone()[0]}"
        return await self._save_ticket(
            tid, ent["intent"], real_cid, reg_email, ent["order_id"], ent["amount_gbp"], safe_text, True, plugin_override
        )

    async def add_ticket_note(
        self,
        ticket_id: str,
        note_text: str = "",
        audio_path: Path | None = None,
        plugin_override: str | None = None,
    ) -> dict[str, Any]:
        # Append a follow up file or text note to an existing ticket
        tid = ticket_id.strip().upper()
        try:
            raw_note = self._read_input(note_text, audio_path)
        except Exception as exc:
            if not audio_path:
                raise
            err = self.log_error("file_check", str(exc), ticket_id=tid)
            reply = f"We could not read your follow up file ({err['error_id']}: {exc}). Please resend a clean .wav, .mp3, or .txt file."
            audio_out, lufs = await self._speak("resend_note", reply)
            return {
                "ticket_id": tid,
                "verified_customer": True,
                "status": "NEEDS_VALID_FILE",
                "spoken_reply": reply,
                "audio_path": audio_out,
                "audio_lufs": lufs,
            }

        self.guard.check_technical_manipulation(raw_note)
        safe_note = self.guard.redact_pii(raw_note)
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM tickets WHERE ticket_id = ?", (tid,)).fetchone()
            if not row:
                raise ValueError(f"Ticket {tid} not found.")
            cust = conn.execute("SELECT email FROM customers WHERE customer_id = ?", (row["customer_id"],)).fetchone()
            reg_email = cust["email"] if cust else "unknown@example.co.uk"

        ent = self._extract(safe_note)
        return await self._save_ticket(
            tid,
            row["intent"],
            row["customer_id"],
            reg_email,
            ent["order_id"] or row["order_id"],
            ent["amount_gbp"] if ent["amount_gbp"] is not None else row["amount_gbp"],
            f"{row['notes']}\n[Follow up]: {safe_note}",
            False,
            plugin_override,
        )

    def ask_followup_question(self, question: str) -> dict[str, Any]:
        # Answer questions across tickets, security alerts, and error logs
        q = question.strip().lower()
        if not q:
            raise ValueError("Please enter a follow up question.")
        with self._conn() as conn:
            tickets = conn.execute("SELECT * FROM tickets ORDER BY ticket_id DESC").fetchall()
            audits = conn.execute("SELECT * FROM security_audits ORDER BY incident_id DESC").fetchall()
            errors = conn.execute("SELECT * FROM error_logs ORDER BY error_id DESC").fetchall()

        tid_m = re.search(r"\b(TKT-\d+)\b", question, re.IGNORECASE)
        if tid_m:
            target = tid_m.group(1).upper()
            match = next((t for t in tickets if t["ticket_id"] == target), None)
            if not match:
                return {"question": question, "answer": f"No ticket found matching {target}."}
            return {
                "question": question,
                "answer": f"{match['ticket_id']} ({match['intent']}): {match['status']} [{match['priority']}] - {match['spoken_reply']}",
            }

        if any(w in q for w in ("error", "fail", "plugin", "broken")):
            if not errors:
                return {"question": question, "answer": "No errors logged."}
            lines = [f"{e['error_id']}: {e['message']} (Fix: {e['suggested_fix']})" for e in errors[:5]]
            return {"question": question, "answer": "Recent errors: " + " | ".join(lines)}

        if any(w in q for w in ("fraud", "breach", "hack", "security", "block", "alert")):
            if not audits:
                return {"question": question, "answer": "No security alerts triggered."}
            lines = [f"{a['incident_id']} on {a['customer_id']} ({a['threat_type']})" for a in audits[:5]]
            return {"question": question, "answer": "Security alerts: " + " | ".join(lines)}

        if not tickets:
            return {"question": question, "answer": "No tickets created yet."}
        summary = [f"{t['ticket_id']} ({t['customer_id']}): {t['status']}" for t in tickets[:6]]
        return {"question": question, "answer": "Tickets: " + " | ".join(summary)}

    def get_metrics_and_tickets(self) -> dict[str, Any]:
        # Return live KPIs, tickets, security audit copies, error logs, and access control lists
        with self._conn() as conn:
            tickets = [dict(r) for r in conn.execute("SELECT * FROM tickets ORDER BY ticket_id DESC").fetchall()]
            audits = [dict(r) for r in conn.execute("SELECT * FROM security_audits ORDER BY incident_id DESC").fetchall()]
            errors = [dict(r) for r in conn.execute("SELECT * FROM error_logs ORDER BY error_id DESC").fetchall()]
            acl = [dict(r) for r in conn.execute("SELECT * FROM access_control").fetchall()]

        total = len(tickets)
        ftr = sum(1 for t in tickets if t["status"] == "FTR_RESOLVED")
        return {
            "kpis": {
                "total_verified_tickets": total,
                "ftr_resolved": ftr,
                "ftr_rate_percent": round((ftr / total) * 100, 1) if total else 0.0,
                "escalated_to_human": sum(1 for t in tickets if t["status"] == "ESCALATED_TO_HUMAN"),
                "pending_human_error_approvals": sum(1 for e in errors if e["approval_status"] == "PENDING_HUMAN_APPROVAL"),
                "security_breach_alerts": len(audits),
            },
            "tickets": tickets,
            "security_audit_copies": audits,
            "error_logs": errors,
            "whitelist_blacklist": acl,
        }

