from pathlib import Path
import pytest
from voice.agent import Settings, VoiceFTRAgent
from voice.plugins import TicketPluginRouter

@pytest.fixture()
def test_agent(tmp_path: Path) -> VoiceFTRAgent:
    # Create an isolated offline agent using a temporary folder for each test
    cfg = Settings(enable_live_tts=False, data_dir=tmp_path)
    return VoiceFTRAgent(cfg)

def test_malware_upload_blocked_before_opening(test_agent: VoiceFTRAgent) -> None:
    # Confirm disguised Windows executables (MZ header) are blocked before opening
    disguised_exe = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 64
    with pytest.raises(ValueError, match="File check blocked upload"):
        test_agent.guard.scan_audio_bytes("fake_call.wav", disguised_exe)

    # Confirm a genuine WAV header passes the byte check cleanly
    valid_wav = b"RIFF$\x00\x00\x00WAVEfmt " + b"\x00" * 32
    digest = test_agent.guard.scan_audio_bytes("clean_call.wav", valid_wav)
    assert len(digest) == 64

@pytest.mark.anyio
async def test_friendly_rejection_after_three_attempts_and_whitelist_unblock(test_agent: VoiceFTRAgent) -> None:
    # Test 3 friendly rejections followed by an automatic block on attempt 4
    msg = "Hi, I am CUST-501 using attacker@evil.co.uk asking for a refund."

    for attempt in (1, 2, 3):
        res = await test_agent.handle_call(transcript_text=msg)
        assert res["verified_customer"] is False
        assert res["ticket_id"] is None
        assert res["status"] == "REJECTED_UNVERIFIED"
        assert res["failed_attempts"] == attempt
        assert res["blocked"] is False
        assert "not associated with the account" in res["spoken_reply"]

    blocked_res = await test_agent.handle_call(transcript_text=msg)
    assert blocked_res["status"] == "BLOCKED_PRECAUTION"
    assert blocked_res["blocked"] is True
    assert blocked_res["customer_alert_sent"] is True
    assert blocked_res["security_incident_id"] == "SEC-9001"

    # Confirm non owners cannot unblock an identifier
    with pytest.raises(PermissionError):
        test_agent.guard.set_access_list("CUST-501", "wrong@evil.co.uk", "attacker@evil.co.uk", True, False)

    # Confirm the verified account holder can whitelist and unblock
    unblocked = test_agent.guard.set_access_list(
        "CUST-501", "james@donutshop.co.uk", "attacker@evil.co.uk", whitelist=True, blacklist=False
    )
    assert unblocked["status"] == "WHITELIST"
    assert unblocked["blocked"] is False

@pytest.mark.anyio
async def test_mandatory_info_gate_breach_audit_and_human_close(test_agent: VoiceFTRAgent, tmp_path: Path) -> None:
    # Open a fraud ticket missing order ID and amount so it pauses in NEEDS_MORE_INFO
    res1 = await test_agent.handle_call(
        transcript_text="I am CUST-502 (sam@hotvaults.co.uk) and think my account was hacked with unauthorised fraud!"
    )
    assert res1["verified_customer"] is True
    assert res1["status"] == "NEEDS_MORE_INFO"
    assert set(res1["missing_fields"]) == {"order_id", "amount_gbp"}
    assert res1["customer_alert_sent"] is True
    assert (tmp_path / "security_reports" / "SEC-9001_audit_copy.txt").exists()

    # Add missing details and pick Zendesk without API keys to test automatic fallback and error logging
    res2 = await test_agent.add_ticket_note(
        ticket_id=res1["ticket_id"],
        note_text="The unauthorised charge is on order ORD-102 for £650.00.",
        plugin_override="zendesk",
    )
    assert res2["status"] == "ESCALATED_TO_HUMAN"
    assert res2["priority"] == "CRITICAL"
    assert res2["missing_fields"] == []
    assert res2["plugin_dispatch"]["fallback_used"] is True
    assert (tmp_path / "human_tickets" / f"{res1['ticket_id']}_human_handoff.txt").exists()

    # Require explicit human approval for ERR-5001, then close the escalated ticket
    approved = test_agent.approve_error_action("ERR-5001", "Jordan", "Verified fallback to local file")
    assert approved["approval_status"] == "APPROVED_BY_HUMAN"

    closed = test_agent.resolve_human_ticket(res1["ticket_id"], "Jordan", "Account locked and £650 refund issued.")
    assert closed["status"] == "HUMAN_RESOLVED"

@pytest.mark.anyio
async def test_ftr_auto_resolution_pii_masking_and_followup_qa(test_agent: VoiceFTRAgent) -> None:
    # Verify routine refund under £500 closes automatically and masks bank sort codes
    res = await test_agent.handle_call(
        transcript_text="I am CUST-501 (james@donutshop.co.uk) requesting a £120.00 refund on ORD-101. Sort code 20-45-67."
    )
    assert res["verified_customer"] is True
    assert res["status"] == "FTR_RESOLVED"
    assert "20-45-67" not in res["transcript"]
    assert "[HIDDEN_SORT_CODE]" in res["transcript"]

    # Ask a plain English follow up question about the ticket
    qa = test_agent.ask_followup_question("What is the status of TKT-1001?")
    assert "FTR_RESOLVED" in qa["answer"]

def test_third_party_ticket_plugins_and_none_option(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Test none, Slack, Freshservice, Zendesk, Salesforce, and ServiceNow adapters offline
    sent_requests: list[tuple[str, dict]] = []

    class DummyResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {"ticket": {"id": 42}, "id": "5001x00000CaseID", "result": {"number": "INC0010042"}}

    def fake_post(url: str, json: dict, **kwargs) -> DummyResponse:
        sent_requests.append((url, json))
        return DummyResponse()

    monkeypatch.setattr("httpx.post", fake_post)

    payload = {
        "ticket_id": "TKT-2001",
        "intent": "dispute",
        "priority": "CRITICAL",
        "customer_id": "CUST-502",
        "registered_email": "sam@hotvaults.co.uk",
        "order_id": "ORD-102",
        "amount_gbp": 650.00,
        "summary": "Unauthorised charge reported.",
        "audit_hash": "abcdef1234567890",
    }

    router = TicketPluginRouter("local", "local", tmp_path, {})
    assert router.dispatch(payload, plugin_override="none")["external_ref"] == "NO_PLUGIN_CONFIGURED"
    assert TicketPluginRouter("slack", "local", tmp_path, {"slack_webhook_url": "https://slack.test"}).dispatch(payload)["plugin"] == "slack"
    assert TicketPluginRouter("freshservice", "local", tmp_path, {"freshservice_domain": "acme", "freshservice_api_key": "k"}).dispatch(payload)["external_ref"] == "FS_42"
    assert TicketPluginRouter("zendesk", "local", tmp_path, {"zendesk_subdomain": "acme", "zendesk_email": "a@b.co.uk", "zendesk_api_token": "t"}).dispatch(payload)["external_ref"] == "ZD_42"
    assert TicketPluginRouter("salesforce", "local", tmp_path, {"salesforce_instance_url": "https://salesforce.com", "salesforce_access_token": "t"}).dispatch(payload)["external_ref"] == "SF_5001x00000CaseID"
    assert TicketPluginRouter("servicenow", "local", tmp_path, {"servicenow_instance": "acme", "servicenow_username": "u", "servicenow_password": "p"}).dispatch(payload)["external_ref"] == "SN_INC0010042"
    assert len(sent_requests) == 5
