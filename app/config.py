import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / '.env')

DATA_DIR = BASE_DIR / 'data'
REPORTS_DIR = BASE_DIR / 'reports'
PLAYBOOKS_DIR = BASE_DIR / 'playbooks'

_BLOCKED_IPS_PATH_VALUE = os.getenv('BLOCKED_IPS_PATH', 'data/blocked_ips.txt').strip() or 'data/blocked_ips.txt'
_BLOCKED_IPS_PATH = Path(_BLOCKED_IPS_PATH_VALUE)
if not _BLOCKED_IPS_PATH.is_absolute():
    _BLOCKED_IPS_PATH = BASE_DIR / _BLOCKED_IPS_PATH


def _parse_chat_ids(value: str) -> set[str]:
    chat_ids = set()
    for item in value.split(','):
        chat_id = item.strip()
        if chat_id and chat_id.lstrip('-').isdigit():
            chat_ids.add(chat_id)
    return chat_ids


SUPPORTED_INCIDENT_TYPES = {
    'malicious_ip',
    'brute_force',
    'port_scan',
    'suspicious_file',
    'blocked_ip_contact',
}
SUPPORTED_SEVERITIES = {'low', 'medium', 'high', 'critical'}
ALERT_SEVERITIES = {'high', 'critical'}

TELEGRAM_ENABLED = os.getenv('TELEGRAM_ENABLED', 'false').lower() == 'true'
TELEGRAM_BOT_TOKEN = os.getenv('TELEGRAM_BOT_TOKEN', '').strip()
TELEGRAM_CHAT_ID = os.getenv('TELEGRAM_CHAT_ID', '').strip()
TELEGRAM_COMMANDS_ENABLED = os.getenv('TELEGRAM_COMMANDS_ENABLED', 'false').lower() == 'true'
ALLOWED_CHAT_IDS = _parse_chat_ids(os.getenv('ALLOWED_CHAT_IDS', ''))
if TELEGRAM_CHAT_ID and TELEGRAM_CHAT_ID not in {'your_chat_id_here', 'your_owner_chat_id_here'} and TELEGRAM_CHAT_ID.lstrip('-').isdigit():
    ALLOWED_CHAT_IDS.add(TELEGRAM_CHAT_ID)

OTX_API_KEY = os.getenv('OTX_API_KEY', '').strip()
ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY', '').strip()
ABUSEIPDB_TEST_IP = os.getenv('ABUSEIPDB_TEST_IP', '8.8.8.8').strip()
MAX_EXTERNAL_INCIDENTS = int(os.getenv('MAX_EXTERNAL_INCIDENTS', '5'))

BLOCKED_IPS_FILE = _BLOCKED_IPS_PATH
QUARANTINED_FILES_FILE = DATA_DIR / 'quarantined_files.txt'
INCIDENT_HISTORY_FILE = DATA_DIR / 'incident_history.json'
INCIDENT_HISTORY_CSV_FILE = DATA_DIR / 'incident_history.csv'
SAMPLE_INCIDENTS_FILE = DATA_DIR / 'sample_incidents.json'
WATCHLIST_IPS_FILE = DATA_DIR / 'watchlist_ips.txt'

DEDUP_MINUTES = int(os.getenv('DEDUP_MINUTES', '10'))
BRUTE_FORCE_REPEAT_THRESHOLD = int(os.getenv('BRUTE_FORCE_REPEAT_THRESHOLD', '3'))
TIME_FORMAT = '%Y-%m-%d %H:%M:%S'
RUN_TIMESTAMP_FORMAT = '%Y%m%d_%H%M%S'

LOCAL_TRAFFIC_MONITOR_ENABLED = os.getenv('LOCAL_TRAFFIC_MONITOR_ENABLED', 'true').lower() == 'true'
TRAFFIC_MONITOR_INTERVAL = int(os.getenv('TRAFFIC_MONITOR_INTERVAL', '5'))
TRAFFIC_MONITOR_SNAPSHOTS = int(os.getenv('TRAFFIC_MONITOR_SNAPSHOTS', '3'))
BLOCKED_IP_ALERT_COOLDOWN = int(os.getenv('BLOCKED_IP_ALERT_COOLDOWN', '300'))


PACKET_CAPTURE_ENABLED = os.getenv('PACKET_CAPTURE_ENABLED', 'true').lower() == 'true'
PACKET_CAPTURE_DURATION = int(os.getenv('PACKET_CAPTURE_DURATION', '15'))
PACKET_CAPTURE_LIMIT = int(os.getenv('PACKET_CAPTURE_LIMIT', '300'))
PACKET_CAPTURE_FILTER = os.getenv('PACKET_CAPTURE_FILTER', 'ip')
PACKET_CAPTURE_INTERFACE = os.getenv('PACKET_CAPTURE_INTERFACE', '').strip() or None
BLOCKED_IPS_PATH = BLOCKED_IPS_FILE
