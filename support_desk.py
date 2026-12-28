import asyncio
from pathlib import Path
import gradio as gr
from voice.agent import VoiceFTRAgent

# Start the local support agent and database
agent = VoiceFTRAgent()

def process_call(audio_filepath: str | None, transcript: str, plugin_choice: str):
    # Handle a new voice recording, uploaded file, or typed support message
    try:
        audio_path = Path(audio_filepath) if audio_filepath else None
        override = None if plugin_choice == "default (.env)" else plugin_choice
        data = asyncio.run(
            agent.handle_call(transcript_text=transcript or "", audio_path=audio_path, plugin_override=override)
        )
        return data, data.get("audio_path"), agent.get_metrics_and_tickets()
    except Exception as exc:
        agent.log_error("call_handler", str(exc))
        return {"error": str(exc)}, None, agent.get_metrics_and_tickets()

def add_followup_note(ticket_id: str, audio_filepath: str | None, note_text: str, plugin_choice: str):
    # Add missing mandatory details to an open ticket and recheck rules
    try:
        audio_path = Path(audio_filepath) if audio_filepath else None
        override = None if plugin_choice == "default (.env)" else plugin_choice
        data = asyncio.run(
            agent.add_ticket_note(
                ticket_id=ticket_id, note_text=note_text or "", audio_path=audio_path, plugin_override=override
            )
        )
        return data, data.get("audio_path"), agent.get_metrics_and_tickets()
    except Exception as exc:
        agent.log_error("followup_note", str(exc), ticket_id=ticket_id)
        return {"error": str(exc)}, None, agent.get_metrics_and_tickets()

def update_access_rule(
    customer_id: str, registered_email: str, target_identifier: str, whitelist: bool, blacklist: bool
):
    # Let a verified account holder allow or block an email address or UK phone number
    try:
        res = agent.guard.set_access_list(
            customer_id=customer_id,
            registered_email=registered_email,
            target_identifier=target_identifier,
            whitelist=whitelist,
            blacklist=blacklist,
        )
        return res, agent.get_metrics_and_tickets()
    except Exception as exc:
        return {"error": str(exc)}, agent.get_metrics_and_tickets()

def close_human_ticket(ticket_id: str, agent_name: str, resolution_note: str):
    # Allow a Tier 2 human specialist to close an escalated ticket
    try:
        res = agent.resolve_human_ticket(ticket_id, agent_name, resolution_note)
        return res, agent.get_metrics_and_tickets()
    except Exception as exc:
        return {"error": str(exc)}, agent.get_metrics_and_tickets()

def approve_error(error_id: str, reviewer_name: str, human_note: str):
    # Require human sign off before marking a logged error as resolved
    try:
        res = agent.approve_error_action(error_id, reviewer_name, human_note)
        return res, agent.get_metrics_and_tickets()
    except Exception as exc:
        return {"error": str(exc)}, agent.get_metrics_and_tickets()

def get_error_report_file() -> str:
    # Prepare the plain text error report so it can be downloaded in the browser
    report_path = agent.cfg.data_dir / "error_report.txt"
    if not report_path.exists():
        report_path.write_text("SYSTEM AND PLUGIN ERROR REPORT\nNo errors logged yet.\n", encoding="utf-8")
    return str(report_path)

# Build the local Gradio support dashboard
with gr.Blocks(title="Voice FTR Support & Fraud Access Desk") as demo:
    gr.Markdown("## Voice FTR Support & Fraud Access Desk")
    gr.Markdown(
        "Speak into your mic or upload a .wav, .mp3, or .txt file. Enforces customer checks, file safety scans, "
        "mandatory ticket fields, 3 attempt blocks, and UK GDPR masking at £0 cost."
    )

    with gr.Row():
        with gr.Column():
            # Section 1: Incoming call or text request
            gr.Markdown("### 1. Customer Voice / Text Call")
            call_audio = gr.Audio(
                sources=["microphone", "upload"], type="filepath", label="Speak or Upload Call (.wav/.mp3)"
            )
            call_text = gr.Textbox(
                lines=2,
                label="Or Type Message",
                placeholder="e.g. I am CUST-501 (james@donutshop.co.uk) requesting a £120 refund on ORD-101",
            )
            call_plugin = gr.Dropdown(
                choices=["default (.env)", "none", "local", "slack", "freshservice", "zendesk", "salesforce", "servicenow"],
                value="default (.env)",
                label="Escalation Ticket Plugin",
            )
            call_btn = gr.Button("Process Customer Call", variant="primary")

            # Section 2: Follow up note for missing mandatory fields
            gr.Markdown("### 2. Customer Follow Up Note (Add Missing Mandatory Info)")
            note_tid = gr.Textbox(label="Ticket ID", placeholder="e.g. TKT-1001")
            note_audio = gr.Audio(sources=["microphone", "upload"], type="filepath", label="Speak Follow Up Note")
            note_text = gr.Textbox(lines=2, label="Or Type Missing Info", placeholder="e.g. Order ORD-102 for £650")
            note_btn = gr.Button("Add Note & Re-Evaluate")

        with gr.Column():
            # Section 3: Account holder whitelist and blacklist controls
            gr.Markdown("### 3. Account Holder Access Control (Whitelist / Blacklist)")
            acl_cid = gr.Textbox(label="Account Holder ID", placeholder="CUST-501")
            acl_email = gr.Textbox(label="Registered Account Email", placeholder="james@donutshop.co.uk")
            acl_target = gr.Textbox(label="Email or UK Phone to Allow/Block", placeholder="attacker@evil.co.uk")
            with gr.Row():
                chk_white = gr.Checkbox(label="Whitelist (Unblock)")
                chk_black = gr.Checkbox(label="Blacklist (Block)")
            acl_btn = gr.Button("Save Access Rule")

            # Spoken reply player and JSON response panel
            gr.Markdown("### Spoken Agent Reply & Decision")
            reply_audio = gr.Audio(label="UK English Agent Reply (-16 LUFS)", autoplay=True)
            decision_out = gr.JSON(label="Call / Ticket Decision")

    # Section 4: Tier 2 human support queue
    gr.Markdown("### 4. Tier 2 Human Support Queue (Close Escalated Tickets)")
    with gr.Row():
        h_tid = gr.Textbox(label="Escalated Ticket ID", placeholder="e.g. TKT-1001")
        h_name = gr.Textbox(label="Human Agent Name", placeholder="e.g. Jordan (Tier 2)")
        h_note = gr.Textbox(label="Resolution Note", placeholder="e.g. Verified ID and issued manual £650 refund")
    h_btn = gr.Button("Close Human Ticket")

    # Section 5: Error report download and human approval gate
    gr.Markdown("### 5. Error Report Download & Human Approval Gate (No Auto Database Edits)")
    with gr.Row():
        err_id_in = gr.Textbox(label="Error ID", placeholder="e.g. ERR-5001")
        err_rev_in = gr.Textbox(label="Reviewer Name", placeholder="e.g. Jordan")
        err_note_in = gr.Textbox(label="Approval Note", placeholder="e.g. Added API key to .env")
    with gr.Row():
        err_approve_btn = gr.Button("Approve Error Fix")
        dl_err_btn = gr.Button("Download error_report.txt")
    err_file_out = gr.File(label="Error Report (.txt)")

    # Section 6: Follow up questions across tickets, alerts, and errors
    gr.Markdown("### 6. Ask Follow Up Questions (Tickets, Security Alerts & Error Reports)")
    with gr.Row():
        q_input = gr.Textbox(
            label="Ask a Question",
            placeholder="e.g. What is the status of TKT-1001? / Were there any plugin errors or fraud alerts?",
        )
        q_btn = gr.Button("Ask Agent")

    # Section 7: Live KPIs and SQLite audit ledger
    gr.Markdown("### 7. Live FTR KPIs, Ticket Queue, Security Breach Audits & Access List")
    refresh_btn = gr.Button("Refresh Dashboard")
    board_out = gr.JSON(value=agent.get_metrics_and_tickets(), label="Live Support & Security Ledger")

    # Keep Whitelist and Blacklist checkboxes mutually exclusive
    chk_white.change(lambda w: False if w else gr.update(), inputs=chk_white, outputs=chk_black)
    chk_black.change(lambda b: False if b else gr.update(), inputs=chk_black, outputs=chk_white)

    # Connect dashboard buttons to Python handlers
    call_btn.click(process_call, inputs=[call_audio, call_text, call_plugin], outputs=[decision_out, reply_audio, board_out])
    note_btn.click(
        add_followup_note, inputs=[note_tid, note_audio, note_text, call_plugin], outputs=[decision_out, reply_audio, board_out]
    )
    acl_btn.click(
        update_access_rule,
        inputs=[acl_cid, acl_email, acl_target, chk_white, chk_black],
        outputs=[decision_out, board_out],
    )
    h_btn.click(close_human_ticket, inputs=[h_tid, h_name, h_note], outputs=[decision_out, board_out])
    err_approve_btn.click(
        approve_error, inputs=[err_id_in, err_rev_in, err_note_in], outputs=[decision_out, board_out]
    )
    dl_err_btn.click(get_error_report_file, outputs=err_file_out)
    q_btn.click(lambda q: agent.ask_followup_question(q), inputs=q_input, outputs=decision_out)
    refresh_btn.click(lambda: agent.get_metrics_and_tickets(), outputs=board_out)

if __name__ == "__main__":
    demo.launch(server_name="127.0.0.1", server_port=7860)
