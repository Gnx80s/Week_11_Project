# IR Automation

IR Automation is a lightweight Incident Response automation demo platform that combines:

- External threat intelligence ingestion
- Local incident collection
- Live packet capture
- Incident parsing and validation
- Playbook-based response actions
- Telegram alerting for high-severity incidents
- Telegram command bot for remote IR actions
- Run-based reporting, CSV exports, and visual charts

## Features

- Fetches external incidents from AlienVault OTX and AbuseIPDB
- Loads local incidents from sample data, watchlist IPs, and incident history
- Captures live packets for a configurable monitoring window
- Converts blocked-IP packet hits into `blocked_ip_contact` incidents
- Merges packet incidents with feed and local incidents
- Parses, validates, and deduplicates incidents before response handling
- Runs incident response playbooks by incident type
- Simulates safe response actions such as blocking IPs and quarantining files
- Sends Telegram alerts when enabled
- Supports Telegram commands for status, reports, packet stats, blocked IP management, and starting one IR run
- Exposes a reusable `run_ir_pipeline()` function for terminal and Telegram-triggered runs
- Maintains incident history in both JSON and CSV format
- Writes logs, incident reports, summaries, processed JSON/CSV, and charts into timestamped run folders

## Pipeline Flow

The main orchestration script runs in this order:

1. Create a timestamped run folder
2. Fetch external and local incidents
3. Capture live packets for 15 seconds by default
4. Merge packet incidents with feed and local incidents
5. Parse, validate, and deduplicate incidents
6. Run the IR engine
7. Write reports, charts, and JSON/CSV exports

The same workflow is wrapped in `app.main.run_ir_pipeline()`, so the terminal app and Telegram `/start_ir` command run the same pipeline logic.

## Live Packet Capture System

- Packet capture is controlled through `.env` settings:
  - `PACKET_CAPTURE_ENABLED`
  - `PACKET_CAPTURE_DURATION`
  - `PACKET_CAPTURE_LIMIT`
  - `PACKET_CAPTURE_FILTER`
  - `PACKET_CAPTURE_INTERFACE`
  - `BLOCKED_IPS_PATH`
- Captured packet artifacts are stored in each run folder when capture succeeds.
- Packet capture reports include:
  - Total packets captured
  - Blocked IP hits
  - Top destination IPs
  - Top blocked destination IPs
  - Protocol distribution
- A packet becomes an incident when its destination IP matches the blocked IP list.

On macOS and Linux, live packet capture may require elevated permissions:

```bash
sudo python3 -m app.main
```

## API Setup

### 1. AlienVault OTX

- Visit: https://otx.alienvault.com
- Create an account
- Open Settings
- Copy your API key

### 2. AbuseIPDB

- Visit: https://www.abuseipdb.com
- Create an account
- Open API settings
- Generate an API key

### 3. Telegram Bot Alerts

- Open Telegram and create a bot with BotFather
- Copy the bot token
- Get the chat ID for the chat that should receive alerts
- Add approved Telegram users to `ALLOWED_CHAT_IDS` as comma-separated chat IDs
- Set `TELEGRAM_ENABLED=true` only when you want Telegram alerts sent

### 4. Create `.env`

```bash
TELEGRAM_BOT_TOKEN=your_bot_token_here
TELEGRAM_CHAT_ID=your_chat_id_here
TELEGRAM_ENABLED=true
TELEGRAM_COMMANDS_ENABLED=true
ALLOWED_CHAT_IDS=123456789,987654321

OTX_API_KEY=your_otx_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
ABUSEIPDB_TEST_IP=8.8.8.8
MAX_EXTERNAL_INCIDENTS=5

DEDUP_MINUTES=10
BRUTE_FORCE_REPEAT_THRESHOLD=3

LOCAL_TRAFFIC_MONITOR_ENABLED=true
TRAFFIC_MONITOR_INTERVAL=5
TRAFFIC_MONITOR_SNAPSHOTS=3
BLOCKED_IP_ALERT_COOLDOWN=300

PACKET_CAPTURE_ENABLED=true
PACKET_CAPTURE_DURATION=15
PACKET_CAPTURE_LIMIT=300
PACKET_CAPTURE_FILTER=ip
PACKET_CAPTURE_INTERFACE=
BLOCKED_IPS_PATH=data/blocked_ips.txt
```

---

## Requirements

- Python 3.8 or higher
- Internet connection for live API fetching
- Packet capture permissions for live sniffing
- Telegram bot token and chat ID if alerts are enabled
- No extra dependency is needed for CSV support because it uses Python's standard library

---

## Installation

### 1. Clone or open the project folder

```bash
cd "Week 11 Project/Codes"
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

## Usage

Run the main orchestration script from your terminal:

```bash
sudo python3 -m app.main
```

For live packet capture, use elevated permissions if your operating system requires them:

```bash
sudo python3 -m app.main
```

Run the Telegram command bot:

```bash
sudo python3 -m app.telegram_bot
```

Use `sudo` for the Telegram bot only if you want `/start_ir` to perform live packet capture from inside the bot and your operating system requires elevated capture permissions.

## Telegram Command Bot

The Telegram command bot uses a persistent reply-keyboard interface and simple long polling through the Telegram Bot HTTP API. It only responds to chat IDs listed in `ALLOWED_CHAT_IDS`. The owner `TELEGRAM_CHAT_ID` is also allowed automatically for backward compatibility.

Main menu:

- `Status`
- `Stats`
- `Packet Stats`
- `Blocked IPs`
- `Run IR`
- `Reports`
- `Cancel`

Blocked IPs submenu:

- `View List`
- `Add IP`
- `Remove IP`
- `Back`

Reports submenu:

- `Charts`
- `Latest Charts`
- `Download Report`
- `Back`

Supported commands:

- `/help` - show supported commands
- `/status` - show system status
- `/blockedips` - list blocked IPs
- `/blockip` - start guided blocked IP add flow
- `/blockip <ip>` - add a blocked IP directly
- `/unblockip` - start guided blocked IP remove flow
- `/unblockip <ip>` - remove a blocked IP directly
- `/cancel` - cancel active guided flow
- `/recent` - show recent incidents
- `/lastreport` - show latest run summary
- `/start_ir` - run the IR pipeline once
- `/stats` - show quick incident stats
- `/packetstats` - show latest packet capture stats
- `/charts` - list chart types available from the latest run
- `/chart <type>` - send one chart image
- `/latestcharts` - send key charts from the latest run
- `/downloadreport` - zip and send the latest run folder

Chart keywords:

- `incidents`
- `severity`
- `actions`
- `top_ips`
- `blocked_hits`
- `processes`
- `packet_destinations`
- `packet_protocols`

The `/start_ir` command sends progress updates while the pipeline runs:

<pre>
Running IR pipeline...
Fetching threat feeds...
Analyzing traffic...
Processing incidents...
Generating reports...
Generating charts...
</pre>

Then it returns a short completion summary and sends key charts when available:

<pre>
IR pipeline completed
- Incidents processed: 7
- Packet capture: Enabled
- Blocked IP hits: 3
- Run folder: run_YYYYMMDD_HHMMSS
- Charts generated: 6
</pre>

Example command replies:

<pre>
IR Automation Status
- Bot online: ON
- Telegram alerts: ON
- Telegram commands: ON
- Packet capture: ON
- Traffic monitor: ON
- Blocked IPs: 12
- Incident history entries: 34
</pre>

<pre>
IR Quick Stats
- Total incidents: 34
- Severity: high=10, medium=14, low=8, critical=2
- Types: blocked_ip_contact=12, malicious_ip=7, brute_force=9
- Blocked IPs: 12
</pre>

---

## How to Use

- Add local sample incidents in `data/sample_incidents.json`
- Add watchlist IPs in `data/watchlist_ips.txt`
- Add blocked IPs in `data/blocked_ips.txt`
- Configure API keys and runtime settings in `.env`
- Run the pipeline
- Review the newest folder in `reports/`
- Check the generated incident report, summary files, processed incident JSON/CSV, charts, and run log

---

## Incident Types

Supported incident types:

- `malicious_ip`
- `brute_force`
- `port_scan`
- `suspicious_file`
- `blocked_ip_contact`

Supported severities:

- `low`
- `medium`
- `high`
- `critical`

---

## Project Structure

<pre>
Week_11_Project/
├── app/
│   ├── config.py
│   ├── engine.py
│   ├── logger.py
│   ├── main.py
│   ├── notifier.py
│   ├── parser.py
│   ├── playbook_manager.py
│   ├── reporting.py
│   ├── responder.py
│   ├── run_context.py
│   ├── telegram_bot.py
│   ├── utils.py
│   └── validator.py
|
├── incident_sources/
│   ├── external_feed_loader.py
│   ├── local_packet_capture.py
│   ├── local_source_loader.py
│   ├── local_traffic_monitor.py
│   └── source_manager.py
|
├── playbooks/
│   ├── blocked_ip_contact.json
│   ├── brute_force.json
│   ├── malicious_ip.json
│   ├── port_scan.json
│   └── suspicious_file.json
|
├── data/
│   ├── blocked_ips.txt
│   ├── incident_history.csv
│   ├── incident_history.json
│   ├── quarantined_files.txt
│   ├── sample_incidents.json
│   └── watchlist_ips.txt
|
├── reports/
├── .env
├── README.md
└── requirements.txt
</pre>

---

## Expected Console Output

<pre>
======================================================================
IR Automation Engine Started
======================================================================
[INFO] Starting live packet capture window (15s)...

Incident ID: IR-2026-SAMPLE-001
Type: brute_force
Severity: high
Status: resolved
Actions Taken:

- Incident IR-2026-SAMPLE-001 saved to history
- IP already blocked: 192.168.1.55
- Report updated for IR-2026-SAMPLE-001
Telegram Alert Result: Telegram sent successfully: message_id=123
======================================================================
Run folder created: reports/run_YYYYMMDD_HHMMSS
Incident report: reports/run_YYYYMMDD_HHMMSS/incident_report.txt
Summary JSON: reports/run_YYYYMMDD_HHMMSS/run_summary.json
Processed incidents JSON: reports/run_YYYYMMDD_HHMMSS/processed_incidents.json
Processed incidents CSV: reports/run_YYYYMMDD_HHMMSS/processed_incidents.csv
Charts folder: reports/run_YYYYMMDD_HHMMSS/charts
Run log: reports/run_YYYYMMDD_HHMMSS/ir_engine.log
Total incidents processed: 1
</pre>

### Output Artifacts

After execution, the system generates:

- `incident_report.txt`
- `run_summary.txt`
- `run_summary.json`
- `processed_incidents.json`
- `processed_incidents.csv`
- `ir_engine.log`
- Chart images in `charts/`
- Packet capture JSON and text reports when live packet capture succeeds
- `packet_capture_summary.json` when live packet capture succeeds
- `packet_capture_report.txt` when live packet capture succeeds
- `telegram_bot.log` in `reports/` only when Telegram command errors need to be logged
- `ir_pipeline_error.log` in `reports/` only when the reusable pipeline fails before a run folder can finish

Long-term incident history is maintained in:

- `data/incident_history.json`
- `data/incident_history.csv`

---

## Notes

- `block_ip` is simulated by writing IPs to `data/blocked_ips.txt`.
- `quarantine_file` is simulated by writing file paths to `data/quarantined_files.txt`.
- Telegram alerts are sent only for high or critical incidents.
- Telegram commands are enabled only when `TELEGRAM_COMMANDS_ENABLED=true`.
- Telegram commands only respond to approved chat IDs from `ALLOWED_CHAT_IDS`.
- Add multiple Telegram users with comma-separated numeric chat IDs, then restart the bot.
- `/start_ir` calls `run_ir_pipeline()` directly instead of launching a subprocess.
- JSON remains the main structured incident format; CSV is added for analytics and easier export.
- Run logs are written inside each timestamped report folder as `ir_engine.log`.
- The project no longer creates or writes to a separate root `logs/` folder.
- External API loaders safely skip when keys are missing.
- Packet capture safely reports an error if the current terminal does not have sniffing permission.

---

## Disclaimer

IR Automation is provided strictly for educational and defensive cybersecurity purposes.
This project is intended to demonstrate incident ingestion, response playbooks, alerting, packet capture, reporting, and security analysis workflows in a controlled and lawful environment.

You must not use this project to:

- perform unauthorized scanning or interception
- target systems you do not own or have explicit permission to test
- conduct malicious activity of any kind
- violate applicable laws, regulations, or organizational policies

Threat intelligence data may be incomplete, stale, or inaccurate. Alerts and detections generated by this system should not be treated as authoritative without validation.
The author provides this project as is without warranties of any kind and assumes no liability for misuse, damage, or legal consequences resulting from its use.
By using this project, you agree to use it responsibly, ethically, and only in authorized environments.
