# Voice First Time Resolution Support Agent

[![voice-support](https://github.com/rma10000/voice-ftr-support-agent/actions/workflows/voice-support.yml/badge.svg)](https://github.com/rma10000/voice-ftr-support-agent/actions/workflows/voice-support.yml)

UK customer support desk and fraud access agent built with Python, Whisper, UK English voice synthesis, SQLite, and Gradio to handle voice and text calls, file safety checks, 3 attempt precaution blocks, mandatory ticket fields, pluggable helpdesk routing, and human approved error logs

## Why I Built This

* Customer support queues slow down fast when basic checks are missing: unverified callers probe customer accounts, renamed executable files slip into audio uploads, and incomplete tickets waste specialist time
* Clear Python and SQL rules come first: uploaded files are checked for valid audio headers and executable signatures before opening, UK bank sort codes and card numbers are hidden before saving logs, and mandatory ticket fields are checked before closing or escalating any case
* Security and account controls: checks real customer records in SQLite, blocks email addresses or phone numbers after 3 failed tries, limits Whitelist and Blacklist controls to the real account holder, and saves SHA256 signed breach audit copies
* Pluggable helpdesks and human sign off: sends escalated tickets to none, local, slack, freshservice, zendesk, salesforce, or servicenow with automatic fallback, logs errors with plain English fixes in `error_report.txt` without changing SQLite automatically, and serves a single port web console with follow up questions

## Before and After
How file byte checks, 3 attempt blocks, mandatory field gates, and helpdesk fallbacks prevent bad escalations and silent failures

### Before 
* A renamed .exe file uploaded as .wav breaks speech transcription, an attacker guesses customer details repeatedly without getting blocked, or a missing helpdesk API key drops an escalated fraud ticket silently

### After 
* Clean First Time Resolution: CUST-501 (`james@donutshop.co.uk`) asking for a £120.00 refund on ORD-101 passes verification, hides sort code 20-45-67 as [HIDDEN_SORT_CODE], closes automatically (FTR_RESOLVED), and speaks with a English reply
* File Safety and Resend Check: Uploading a disguised executable (MZ header) or silent audio file is blocked before opening (NEEDS_VALID_FILE), logs ERR-5001 (PENDING_HUMAN_APPROVAL), and asks the caller to resend a clean .wav, .mp3, or .txt file
* 3 Attempt Block and Owner Whitelist: Submitting an unassociated email 3 times returns a polite retry message (REJECTED_UNVERIFIED), blocks on attempt 4 (BLOCKED_PRECAUTION) with security alert SEC-9001, and only unlocks when CUST-501 approves Whitelist access
* Mandatory Field Check and Helpdesk Fallback: Reporting fraud on CUST-502 (`sam@hotvaults.co.uk`) without an order ID pauses in NEEDS_MORE_INFO and sends breach alert SEC-9001; adding ORD-102 for £650.00 escalates as CRITICAL (ESCALATED_TO_HUMAN) and falls back safely to a local handoff file if Zendesk keys are missing


## System Design
![System Design](docs/voicesupportsystemdesign.svg)

## How It Works

Incoming calls, audio files, and `.txt` transcripts move through a four step Python and SQLite pipeline before any ticket or database update

1. File Safety and Speech Input (`fraud_control_access/guard.py`, `voice/agent.py`): `scan_audio_bytes` checks file extensions, size caps, and audio magic bytes before local Whisper transcribes speech; `check_technical_manipulation` blocks override phrases while letting real callers correct mistakes.
2. Customer Check and Precaution Blocks (`guard.py`): `verify_customer` matches `customer_id` and email or UK mobile against SQLite, counting failed tries up to 3 before blocking (`BLOCKED_PRECAUTION`) and sending breach audit reports (`SEC-9001`).
3. Mandatory Field Gate and Helpdesk Router (`voice/agent.py`, `voice/plugins.py`): Tickets missing required fields stay in `NEEDS_MORE_INFO`; complete routine requests close on first contact (`FTR_RESOLVED`), while high risk cases dispatch to `none`, `local`, `slack`, `freshservice`, `zendesk`, `salesforce`, or `servicenow` with fallback.
4. Human Approval Gates and Ledger Q and A (`support_desk.py`, `test_ftr.py`): Tier 2 agents close escalated tickets (`HUMAN_RESOLVED`), reviewers approve error fixes in `error_report.txt` without auto modifying SQLite, and `pytest` plus `bandit` run automated checks.

## First Time Setup and Launch
Both the offline pytest suite and the local Gradio support console execute completely locally with zero external API keys required (£0 runtime cost).

### Mac and Linux 

```bash
git clone https://github.com/rma10000/voice-ftr-support-agent && cd voice-ftr-support-agent
python3 -m venv .venv && source .venv/bin/activate
cp .env.example .env
python -m pip install --upgrade pip && pip install -r requirements.txt
pytest -v && bandit -r voice fraud_control_access support_desk.py
python support_desk.py
```

### Windows PowerShell 5.1

```powershell
git clone https://github.com/rma10000/voice-ftr-support-agent; cd voice-ftr-support-agent
python -m venv .venv; .\.venv\Scripts\Activate.ps1
Copy-Item .env.example .env
python -m pip install --upgrade pip; pip install -r requirements.txt
python -m pytest -v; python -m bandit -r voice fraud_control_access support_desk.py
python support_desk.py
```
(open http://127.0.0.1:7860 in your browser)

### Windows PowerShell 7
```powershell
git clone https://github.com/rma10000/voice-ftr-support-agent; cd voice-ftr-support-agent
python -m venv .venv && .\.venv\Scripts\Activate.ps1
Copy-Item .env.example .env
python -m pip install --upgrade pip && pip install -r requirements.txt
python -m pytest -v; python -m bandit -r voice fraud_control_access support_desk.py
python support_desk.py
```
(open http://127.0.0.1:7860 in your browser)

## Rerunning later
You only need to install packages and copy `.env.example` once—next time, turn on your virtual environment and start the support console

### Mac and Linux:
```bash
source .venv/bin/activate && python support_desk.py
```

### Windows PowerShell (5.1 & 7+):
```powershell
.\.venv\Scripts\Activate.ps1; python support_desk.py
```

## Running Tests and Security Checks Later:
### Powershell 5.1
```powershell 
.\.venv\Scripts\Activate.ps1; python -m pytest -v; python -m bandit -r voice fraud_control_access support_desk.py
```

### Powershell 7+
```powershell
.\.venv\Scripts\Activate.ps1 && python -m pytest -v && python -m bandit -r voice fraud_control_access support_desk.py
```

## Engineering Trade-Offs

Key choices made to keep local setup free and safe while staying ready for enterprise helpdesk integration

* SQLite first with human approval gates: Runs on a local SQLite file (`data/support_desk.db`) with zero external database setup, and requires explicit human sign off before clearing logged errors rather than self healing database state
* Local Whisper and Edge TTS over paid voice APIs: Transcribes audio locally with `faster-whisper` and speaks UK English replies (`en-GB-SoniaNeural`, leveled to `-16 LUFS` via FFmpeg) at £0 runtime cost, with text fallbacks when offline
* Pluggable helpdesk router with `none` and fallback options: Supports `none`, `local`, `slack`, `freshservice`, `zendesk`, `salesforce`, and `servicenow` via `.env` or per call dropdown overrides so single calls can run without plugins or fall back safely if an external API fails
* Single port Gradio console (`support_desk.py`): Serves microphone capture, file upload, Whitelist/Blacklist controls, Tier 2 ticket closure, downloadable `error_report.txt`, and follow up ledger questions on `:7860` with no separate frontend build step

## Room for Improvements

The next steps to expand language coverage, replay protection, and multi agent concurrency

* Multilingual voice support and live translation: Upgrade Whisper from `tiny.en` to multilingual `small` to auto detect caller language, translate masked transcripts into English for deterministic policy checks, speak replies in the caller's native voice, and attach both original and English text to Tier 2 handoff tickets
* Audio replay and synthetic voice checks: Store SHA256 hashes of every processed recording in SQLite to block exact duplicate audio clip replays
* Inbound UK telephony bridge: Connect the local pipeline to an inbound SIP or telephony stream so callers can dial a real support phone number
* Multi desk concurrency (PostgreSQL and Redis): Move from single file SQLite to PostgreSQL and Redis rate limits so multiple Tier 2 specialists can claim tickets and approve error logs concurrently

## Project Structure

```text
voice-ftr-support-agent/
├── .github/
│   └── workflows/
│       └── voice-support.yml              # Runs pytest and bandit static security checks on push
├── docs/
│   ├── voicesupportsystemdesign.svg       # System design
│   └── voicesupporttestresults.png        # Test Results Screenshot
├── fraud_control_access/
│   ├── access_policies.yaml               # Refund caps, 3 attempt limits, mandatory fields, UK GDPR patterns & seed data
│   └── guard.py                           # File byte malware check, technical override guard, PII masking & access lists
├── voice/
│   ├── agent.py                           # Whisper STT, UK TTS (-16 LUFS), FTR rules, human error approval & ledger Q&A
│   └── plugins.py                         # Pluggable router for none, local, Slack, Freshservice, Zendesk, Salesforce & ServiceNow
├── support_desk.py                        # Gradio web console for voice/text calls, Tier 2 queue & error report downloads
├── test_ftr.py                            # Offline pytest suite covering malware blocks, 3 attempt lockouts, FTR & plugins
├── requirements.txt                       # Python dependencies
├── .env.example                           # Environment variables and helpdesk plugin configuration template
├── .gitignore                             # Excludes .env, virtual environments, and local data/ runtime files
└── README.md                              # Project overview and setup guide
```

## Test Results  
![Test Results](docs/voicesupporttestresults.png)
