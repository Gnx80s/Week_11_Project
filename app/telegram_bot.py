import ipaddress
import json
import shutil
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import requests

from app import config
from app.logger import setup_logger
from app.main import run_ir_pipeline
from app.utils import ensure_parent


TELEGRAM_API_URL = f'https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}'
MAIN_MENU = 'main_menu'
BLOCKED_IPS_MENU = 'blocked_ips_menu'
REPORTS_MENU = 'reports_menu'
WAITING_FOR_BLOCK_IP = 'waiting_for_block_ip'
WAITING_FOR_UNBLOCK_IP = 'waiting_for_unblock_ip'

CHART_NAME_MAP = {
    'incidents': ('incidents_by_type.png',),
    'severity': ('incidents_by_severity.png',),
    'actions': ('actions_taken.png',),
    'top_ips': ('top_destination_ips.png',),
    'blocked_hits': ('blocked_ip_hits.png',),
    'processes': ('top_processes.png',),
    'packet_destinations': ('packet_top_destination_ips.png', 'top_packet_destination_ips.png'),
    'packet_protocols': ('packet_protocol_distribution.png', 'packet_protocols.png'),
}

LATEST_CHART_KEYS = ('incidents', 'severity', 'blocked_hits', 'packet_destinations')
ACCESS_DENIED_MESSAGE = 'Access denied. You are not authorized to use this bot.'

chat_states: dict[str, str] = {}


def send_telegram_message(chat_id: str | int, message: str, reply_markup: dict | None = None) -> bool:
    if not config.TELEGRAM_ENABLED:
        print(message)
        return True

    if not _telegram_config_ready():
        print('Telegram bot token is missing.')
        return False

    payload = {
        'chat_id': chat_id,
        'text': message,
    }
    payload['reply_markup'] = json.dumps(reply_markup or build_menu_for_chat(chat_id))

    try:
        response = requests.post(f'{TELEGRAM_API_URL}/sendMessage', data=payload, timeout=10)
        data = response.json()
    except requests.exceptions.RequestException as error:
        print(f'Telegram send failed: {error}')
        return False
    except ValueError:
        print('Telegram send failed: invalid API response')
        return False

    if response.status_code != 200 or not data.get('ok'):
        print(f"Telegram send failed: {data.get('description', 'unknown API error')}")
        return False

    return True


def send_menu(chat_id: str | int, menu: str) -> bool:
    manage_chat_state(chat_id, menu)
    return send_telegram_message(chat_id, _menu_title(menu), reply_markup=build_menu_for_state(menu))


def send_chat_action(chat_id: str | int, action: str = 'typing') -> bool:
    if not config.TELEGRAM_ENABLED or not _telegram_config_ready():
        return False

    try:
        response = requests.post(
            f'{TELEGRAM_API_URL}/sendChatAction',
            data={'chat_id': chat_id, 'action': action},
            timeout=5,
        )
        data = response.json()
    except requests.exceptions.RequestException:
        return False
    except ValueError:
        return False

    return response.status_code == 200 and data.get('ok', False)


def send_loading_message(chat_id: str | int, text: str) -> bool:
    send_chat_action(chat_id)
    return send_telegram_message(chat_id, text)


def send_telegram_photo(chat_id: str | int, file_path: Path, caption: str | None = None) -> bool:
    return _send_telegram_file('sendPhoto', 'photo', chat_id, file_path, caption)


def send_telegram_document(chat_id: str | int, file_path: Path, caption: str | None = None) -> bool:
    return _send_telegram_file('sendDocument', 'document', chat_id, file_path, caption)


def _send_telegram_file(endpoint: str, file_field: str, chat_id: str | int, file_path: Path, caption: str | None = None) -> bool:
    if not file_path.exists():
        send_telegram_message(chat_id, f'File not found:\n{file_path.name}')
        return False

    if not config.TELEGRAM_ENABLED:
        print(f'Would send {file_path}')
        return True

    if not _telegram_config_ready():
        print('Telegram bot token is missing.')
        return False

    data = {'chat_id': chat_id}
    if caption:
        data['caption'] = caption

    try:
        with file_path.open('rb') as file_handle:
            response = requests.post(
                f'{TELEGRAM_API_URL}/{endpoint}',
                data=data,
                files={file_field: file_handle},
                timeout=30,
            )
        result = response.json()
    except requests.exceptions.RequestException as error:
        print(f'Telegram file send failed: {error}')
        return False
    except ValueError:
        print('Telegram file send failed: invalid API response')
        return False

    if response.status_code != 200 or not result.get('ok'):
        print(f"Telegram file send failed: {result.get('description', 'unknown API error')}")
        return False

    return True


def fetch_updates(offset: int | None = None) -> list[dict]:
    if not config.TELEGRAM_ENABLED or not _telegram_config_ready():
        return []

    params = {
        'timeout': 20,
        'allowed_updates': json.dumps(['message']),
    }
    if offset is not None:
        params['offset'] = offset

    try:
        response = requests.get(f'{TELEGRAM_API_URL}/getUpdates', params=params, timeout=30)
        data = response.json()
    except requests.exceptions.RequestException as error:
        print(f'Telegram polling failed: {error}')
        return []
    except ValueError:
        print('Telegram polling failed: invalid API response')
        return []

    if response.status_code != 200 or not data.get('ok'):
        print(f"Telegram polling failed: {data.get('description', 'unknown API error')}")
        return []

    return data.get('result', [])


def load_allowed_chat_ids() -> set[str]:
    return set(config.ALLOWED_CHAT_IDS)


def is_authorized_chat(chat_id: str | int | None) -> bool:
    if chat_id is None:
        return False
    return str(chat_id).strip() in load_allowed_chat_ids()


def load_blocked_ips() -> list[str]:
    path = config.BLOCKED_IPS_FILE
    if not path.exists():
        return []

    blocked_ips = []
    for line in path.read_text(encoding='utf-8').splitlines():
        value = line.strip()
        if value and not value.startswith('#'):
            blocked_ips.append(value)
    return blocked_ips


def save_blocked_ips(blocked_ips: list[str]) -> None:
    ensure_parent(config.BLOCKED_IPS_FILE)
    unique_ips = []
    for ip_address in blocked_ips:
        if ip_address not in unique_ips:
            unique_ips.append(ip_address)

    text = '\n'.join(unique_ips)
    if text:
        text += '\n'
    config.BLOCKED_IPS_FILE.write_text(text, encoding='utf-8')


def validate_ip(ip_text: str) -> bool:
    try:
        ipaddress.ip_address(ip_text.strip())
        return True
    except ValueError:
        return False


def format_blocked_ips(blocked_ips: list[str]) -> str:
    if not blocked_ips:
        return 'No blocked IPs found.'

    shown = blocked_ips[:8]
    lines = [f'Blocked IP List ({len(blocked_ips)} total)']
    for index, ip_address in enumerate(shown, start=1):
        lines.append(f'{index}. {ip_address}')

    remaining = len(blocked_ips) - len(shown)
    if remaining > 0:
        lines.append(f'...and {remaining} more.')

    return '\n'.join(lines)


def get_system_status() -> str:
    incident_count = len(_load_incident_history())
    return (
        'IR Automation Status\n'
        f'- Bot online: ON\n'
        f'- Telegram alerts: {_on_off(config.TELEGRAM_ENABLED)}\n'
        f'- Telegram commands: {_on_off(config.TELEGRAM_COMMANDS_ENABLED)}\n'
        f'- Packet capture: {_on_off(config.PACKET_CAPTURE_ENABLED)}\n'
        f'- Traffic monitor: {_on_off(config.LOCAL_TRAFFIC_MONITOR_ENABLED)}\n'
        f'- Blocked IPs: {len(load_blocked_ips())}\n'
        f'- Incident history entries: {incident_count}'
    )


def get_recent_incidents(limit: int = 5) -> str:
    incidents = _load_incident_history()
    if not incidents:
        return 'No recent incidents found.'

    lines = ['Recent Incidents']
    for incident in incidents[-limit:][::-1]:
        details = str(incident.get('details', 'No details'))[:80]
        lines.append(
            f"- {incident.get('type', 'unknown')} | "
            f"{incident.get('severity', 'unknown')} | "
            f"{incident.get('timestamp', 'unknown time')}\n"
            f"  {details}"
        )
    return '\n'.join(lines)


def get_latest_report_folder() -> Path | None:
    return get_latest_run_folder()


def get_latest_run_folder() -> Path | None:
    if not config.REPORTS_DIR.exists():
        return None

    folders = [path for path in config.REPORTS_DIR.iterdir() if path.is_dir() and path.name.startswith('run_')]
    if not folders:
        return None

    return sorted(folders, key=lambda path: path.name)[-1]


def get_charts_folder(run_folder: Path) -> Path:
    return run_folder / 'charts'


def resolve_chart_name(chart_type: str, run_folder: Path | None = None) -> Path | None:
    chart_key = chart_type.strip().lower()
    if chart_key not in CHART_NAME_MAP:
        return None

    run_folder = run_folder or get_latest_run_folder()
    if not run_folder:
        return None

    charts_folder = get_charts_folder(run_folder)
    for filename in CHART_NAME_MAP[chart_key]:
        chart_path = charts_folder / filename
        if chart_path.exists():
            return chart_path

    return None


def get_available_charts(run_folder: Path | None = None) -> dict[str, Path]:
    run_folder = run_folder or get_latest_run_folder()
    if not run_folder:
        return {}

    available = {}
    for chart_key in CHART_NAME_MAP:
        chart_path = resolve_chart_name(chart_key, run_folder)
        if chart_path:
            available[chart_key] = chart_path
    return available


def count_generated_charts(run_folder: Path | None) -> int:
    if not run_folder:
        return 0

    charts_folder = get_charts_folder(run_folder)
    if not charts_folder.exists():
        return 0

    return len([path for path in charts_folder.iterdir() if path.is_file() and path.suffix.lower() == '.png'])


def zip_run_folder(run_folder: Path) -> Path:
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    zip_base = Path('/tmp') / f'latest_report_{timestamp}'
    zip_path = Path(shutil.make_archive(str(zip_base), 'zip', root_dir=run_folder))
    return zip_path


def get_latest_report_summary() -> str:
    report_folder = get_latest_report_folder()
    if not report_folder:
        return 'No reports available.'

    summary_path = report_folder / 'run_summary.txt'
    if not summary_path.exists():
        return f'Latest report folder found, but run_summary.txt is missing:\n{report_folder.name}'

    wanted_prefixes = (
        'Run Timestamp:',
        'Total Incidents:',
        'Telegram Alerts Sent Successfully:',
        'Blocked IP Contact Visits:',
        'Incident Types:',
        'Severity Counts:',
        'Status Counts:',
        'Source Counts:',
    )
    lines = [
        line
        for line in summary_path.read_text(encoding='utf-8').splitlines()
        if line.startswith(wanted_prefixes)
    ]

    if not lines:
        return f'Latest Report Summary\n- Folder: {report_folder.name}\n- Summary file is empty.'

    return 'Latest Report Summary\n' + f'- Folder: {report_folder.name}\n' + '\n'.join(f'- {line}' for line in lines[:8])


def get_stats_summary() -> str:
    incidents = _load_incident_history()
    severity_counts = Counter(item.get('severity', 'unknown') for item in incidents)
    type_counts = Counter(item.get('type', 'unknown') for item in incidents)

    return (
        'IR Quick Stats\n'
        f'- Total incidents: {len(incidents)}\n'
        f'- Severity: {_format_counter(severity_counts)}\n'
        f'- Types: {_format_counter(type_counts)}\n'
        f'- Blocked IPs: {len(load_blocked_ips())}'
    )


def get_packet_stats_summary() -> str:
    report_folder = get_latest_report_folder()
    if not report_folder:
        return 'No reports available.'

    summary_path = report_folder / 'packet_capture_summary.json'
    if not summary_path.exists():
        return f'No packet capture summary found in latest report folder:\n{report_folder.name}'

    try:
        summary = json.loads(summary_path.read_text(encoding='utf-8'))
    except json.JSONDecodeError:
        return 'Packet capture summary is not valid JSON.'

    top_destinations = _format_pairs(summary.get('top_destination_ips', [])[:3])
    protocols = _format_dict(summary.get('protocol_distribution', {}))

    return (
        'Latest Packet Stats\n'
        f'- Folder: {report_folder.name}\n'
        f"- Packets captured: {summary.get('total_packets_captured', 0)}\n"
        f"- Blocked IP hits: {summary.get('total_blocked_ip_hits', 0)}\n"
        f"- Unique destination IPs: {summary.get('unique_destination_ips', 0)}\n"
        f"- Unique blocked destination IPs: {summary.get('unique_blocked_destination_ips', 0)}\n"
        f'- Top destinations: {top_destinations}\n'
        f'- Protocols: {protocols}'
    )


def run_ir_once(progress_callback=None) -> dict:
    return run_ir_pipeline(show_console=False, progress_callback=progress_callback)


def get_chat_state(chat_id: str | int) -> str | None:
    return chat_states.get(str(chat_id), MAIN_MENU)


def set_chat_state(chat_id: str | int, state: str) -> None:
    chat_states[str(chat_id)] = state


def clear_chat_state(chat_id: str | int) -> bool:
    previous = get_chat_state(chat_id)
    chat_states[str(chat_id)] = MAIN_MENU
    return previous not in {None, MAIN_MENU}


def manage_chat_state(chat_id: str | int, state: str) -> None:
    set_chat_state(chat_id, state)


def handle_text(text: str, chat_id: str | int) -> str:
    text = text.strip()
    chat_key = str(chat_id)
    state = get_chat_state(chat_id)
    menu_text = text.lower()

    if _is_cancel_text(text):
        return _cancel_action(chat_id)

    if menu_text == 'back':
        manage_chat_state(chat_id, MAIN_MENU)
        return 'Main menu'

    if menu_text == 'blocked ips':
        manage_chat_state(chat_id, BLOCKED_IPS_MENU)
        return 'Blocked IPs'

    if menu_text == 'reports':
        manage_chat_state(chat_id, REPORTS_MENU)
        return 'Reports'

    if menu_text in _menu_command_map():
        if state in {WAITING_FOR_BLOCK_IP, WAITING_FOR_UNBLOCK_IP}:
            clear_chat_state(chat_id)
        return handle_command(_menu_command_map()[menu_text], chat_id)

    if text.startswith('/'):
        manage_chat_state(chat_id, MAIN_MENU)
        return handle_command(text, chat_id)

    if state == WAITING_FOR_BLOCK_IP:
        return _handle_block_ip_input(text, chat_key)

    if state == WAITING_FOR_UNBLOCK_IP:
        return _handle_unblock_ip_input(text, chat_key)

    return 'Send /help to see available commands.'


def handle_command(text: str, chat_id: str | int) -> str:
    try:
        parts = text.strip().split()
        command = parts[0].split('@', 1)[0].lower() if parts else ''

        if command in {'/help', '/start'}:
            return _help_text()
        if command == '/cancel':
            return _cancel_action(chat_id)
        if command == '/status':
            return get_system_status()
        if command == '/blockedips':
            return format_blocked_ips(load_blocked_ips())
        if command == '/blockip':
            return _block_ip_command(parts, str(chat_id))
        if command == '/unblockip':
            return _unblock_ip_command(parts, str(chat_id))
        if command == '/recent':
            send_chat_action(chat_id)
            return get_recent_incidents()
        if command == '/lastreport':
            send_chat_action(chat_id)
            return get_latest_report_summary()
        if command == '/start_ir':
            return _start_ir_command(chat_id)
        if command == '/stats':
            send_loading_message(chat_id, 'Gathering incident statistics...')
            return get_stats_summary()
        if command == '/packetstats':
            send_loading_message(chat_id, 'Loading latest packet capture stats...')
            return get_packet_stats_summary()
        if command == '/charts':
            send_loading_message(chat_id, 'Loading available charts...')
            return _charts_command()
        if command == '/chart':
            return _chart_command(parts, chat_id)
        if command == '/latestcharts':
            return _latest_charts_command(chat_id)
        if command == '/downloadreport':
            send_loading_message(chat_id, 'Preparing report...')
            return _download_report_command(chat_id)

        return 'Unknown command. Send /help to see available commands.'
    except Exception as error:
        _log_bot_exception('Telegram command failed')
        return f'Command failed: {type(error).__name__}: {error}'


def run_bot() -> None:
    if not config.TELEGRAM_COMMANDS_ENABLED:
        print('Telegram commands are disabled. Set TELEGRAM_COMMANDS_ENABLED=true to enable them.')
        return

    if not _telegram_config_ready():
        print('Telegram bot token is missing. Check .env.')
        return

    if not load_allowed_chat_ids():
        print('No authorized Telegram chat IDs configured. Set ALLOWED_CHAT_IDS or TELEGRAM_CHAT_ID in .env.')
        return

    print('Telegram command bot is running. Press Ctrl+C to stop.')
    offset = None

    try:
        while True:
            updates = fetch_updates(offset)
            for update in updates:
                offset = update.get('update_id', 0) + 1
                message = update.get('message', {})
                chat = message.get('chat', {})
                chat_id = chat.get('id')
                text = message.get('text', '')

                if not is_authorized_chat(chat_id):
                    send_telegram_message(chat_id, ACCESS_DENIED_MESSAGE, reply_markup={'remove_keyboard': True})
                    continue
                if not text:
                    send_telegram_message(chat_id, 'Send /help to see available commands.')
                    continue

                reply = handle_text(text, chat_id)
                send_telegram_message(chat_id, reply)

            time.sleep(1)
    except KeyboardInterrupt:
        print('Telegram command bot stopped.')


def _help_text() -> str:
    return (
        'IR Automation Commands\n'
        '/help - show this help menu\n'
        '/status - show bot and system status\n'
        '/blockedips - list blocked IPs\n'
        '/blockip - guided add blocked IP flow\n'
        '/blockip <ip> - add an IP directly\n'
        '/unblockip - guided remove blocked IP flow\n'
        '/unblockip <ip> - remove an IP directly\n'
        '/cancel - cancel the current add/remove flow\n'
        '/recent - show latest 5 incidents\n'
        '/lastreport - show latest report summary\n'
        '/start_ir - run the IR pipeline once\n'
        '/stats - show quick incident stats\n'
        '/packetstats - show latest packet capture stats\n'
        '/charts - list available charts\n'
        '/chart <type> - send one chart image\n'
        '/latestcharts - send key charts from latest run\n'
        '/downloadreport - zip and send latest report folder'
    )


def _start_block_ip_flow(chat_key: str) -> str:
    set_chat_state(chat_key, WAITING_FOR_BLOCK_IP)
    return (
        f'Current blocked IPs:\n{format_blocked_ips(load_blocked_ips())}\n\n'
        'Send the IP address you want to add.\n'
        'Send /cancel to stop.'
    )


def _start_unblock_ip_flow(chat_key: str) -> str:
    blocked_ips = load_blocked_ips()
    if not blocked_ips:
        clear_chat_state(chat_key)
        return 'No blocked IPs found.'

    set_chat_state(chat_key, WAITING_FOR_UNBLOCK_IP)
    return (
        f'Current blocked IPs:\n{format_blocked_ips(blocked_ips)}\n\n'
        'Send the IP address you want to remove.\n'
        'Send /cancel to stop.'
    )


def _block_ip_command(parts: list[str], chat_key: str) -> str:
    if len(parts) == 1:
        return _start_block_ip_flow(chat_key)
    if len(parts) != 2:
        return 'Usage: /blockip <ip>'

    return _add_blocked_ip(parts[1].strip(), chat_key=None)


def _unblock_ip_command(parts: list[str], chat_key: str) -> str:
    if len(parts) == 1:
        return _start_unblock_ip_flow(chat_key)
    if len(parts) != 2:
        return 'Usage: /unblockip <ip>'

    return _remove_blocked_ip(parts[1].strip(), chat_key=None)


def _handle_block_ip_input(ip_text: str, chat_key: str) -> str:
    return _add_blocked_ip(ip_text.strip(), chat_key=chat_key)


def _handle_unblock_ip_input(ip_text: str, chat_key: str) -> str:
    return _remove_blocked_ip(ip_text.strip(), chat_key=chat_key)


def _add_blocked_ip(ip_address: str, chat_key: str | None) -> str:
    if not validate_ip(ip_address):
        return 'Invalid IP format. Please send a valid IPv4 or IPv6 address, or /cancel.'

    blocked_ips = load_blocked_ips()
    if ip_address in blocked_ips:
        if chat_key:
            return f'IP is already blocked:\n{ip_address}\n\nSend another IP address or /cancel.'
        return f'IP is already blocked:\n{ip_address}'

    blocked_ips.append(ip_address)
    save_blocked_ips(blocked_ips)
    if chat_key:
        clear_chat_state(chat_key)

    return (
        f'Blocked IP added successfully: {ip_address}\n\n'
        f'Updated blocked IPs:\n{format_blocked_ips(load_blocked_ips())}'
    )


def _remove_blocked_ip(ip_address: str, chat_key: str | None) -> str:
    if not validate_ip(ip_address):
        return 'Invalid IP format. Please send a valid IPv4 or IPv6 address, or /cancel.'

    blocked_ips = load_blocked_ips()
    if ip_address not in blocked_ips:
        if chat_key:
            return f'IP not found in blocked list.\n\nSend another IP address or /cancel.'
        return f'IP was not found in blocked list:\n{ip_address}'

    save_blocked_ips([item for item in blocked_ips if item != ip_address])
    if chat_key:
        clear_chat_state(chat_key)

    return (
        f'Blocked IP removed successfully: {ip_address}\n\n'
        f'Updated blocked IPs:\n{format_blocked_ips(load_blocked_ips())}'
    )


def _start_ir_command(chat_id: str | int) -> str:
    send_chat_action(chat_id)
    send_loading_message(chat_id, 'Running IR pipeline...')

    def progress_update(message: str) -> None:
        send_chat_action(chat_id)
        send_telegram_message(chat_id, message)

    try:
        result = run_ir_once(progress_callback=progress_update)
    except Exception as error:
        _log_bot_exception('IR run failed from Telegram command')
        return f'IR run failed: {type(error).__name__}: {error}'

    if not result.get('success'):
        return f"IR run failed: {result.get('error', 'unknown error')}"

    packet_summary = result.get('packet_capture_summary', {})
    blocked_hits = packet_summary.get('total_blocked_ip_hits', 0)
    run_folder_name = result.get('run_folder_name', 'unknown')
    run_folder = Path(result['run_folder']) if result.get('run_folder') else None
    charts_count = count_generated_charts(run_folder)

    if result.get('packet_capture_error'):
        packet_state = 'Enabled (failed)'
    elif result.get('packet_capture_ran'):
        packet_state = 'Enabled'
    elif result.get('packet_capture_enabled'):
        packet_state = 'Enabled'
    else:
        packet_state = 'Disabled'

    summary_message = (
        'IR pipeline completed\n'
        f"- Incidents processed: {result.get('total_incidents', 0)}\n"
        f'- Packet capture: {packet_state}\n'
        f'- Blocked IP hits: {blocked_hits}\n'
        f'- Run folder: {run_folder_name}\n'
        f'- Charts generated: {charts_count}'
    )
    send_telegram_message(chat_id, summary_message)

    for chart_key in ('incidents', 'severity'):
        chart_path = resolve_chart_name(chart_key, run_folder)
        if chart_path:
            send_telegram_photo(chat_id, chart_path, caption=f'{chart_key} chart')

    return 'Run complete. Use the menu to continue.'


def _charts_command() -> str:
    run_folder = get_latest_run_folder()
    if not run_folder:
        return 'No report folders available yet.'

    available = get_available_charts(run_folder)
    if not available:
        return f'No charts found in latest run:\n{run_folder.name}'

    lines = [f'Available charts from latest run ({run_folder.name}):']
    lines.extend(f'- {chart_key}' for chart_key in available)
    lines.append('\nUse /chart <type> to request one.')
    return '\n'.join(lines)


def _chart_command(parts: list[str], chat_id: str | int) -> str:
    if len(parts) < 2:
        return 'Usage: /chart <type>\nSend /charts to see available chart types.'

    chart_type = parts[1].strip().lower()
    run_folder = get_latest_run_folder()
    if not run_folder:
        return 'No report folders available yet.'

    if chart_type not in CHART_NAME_MAP:
        return f'Unknown chart type: {chart_type}\nSend /charts to see available chart types.'

    chart_path = resolve_chart_name(chart_type, run_folder)
    if not chart_path:
        return f'Chart not found for latest run: {chart_type}'

    send_chat_action(chat_id, action='upload_photo')
    if send_telegram_photo(chat_id, chart_path, caption=f'{chart_type} chart from {run_folder.name}'):
        return f'Sent chart: {chart_type}'
    return f'Could not send chart: {chart_type}'


def _latest_charts_command(chat_id: str | int) -> str:
    run_folder = get_latest_run_folder()
    if not run_folder:
        return 'No report folders available yet.'

    sent = []
    missing = []
    send_chat_action(chat_id, action='upload_photo')
    for chart_key in LATEST_CHART_KEYS:
        chart_path = resolve_chart_name(chart_key, run_folder)
        if not chart_path:
            missing.append(chart_key)
            continue
        if send_telegram_photo(chat_id, chart_path, caption=f'{chart_key} chart from {run_folder.name}'):
            sent.append(chart_key)

    if not sent:
        return f'No key charts found in latest run:\n{run_folder.name}'

    message = f"Sent latest key charts: {', '.join(sent)}"
    if missing:
        message += f"\nMissing: {', '.join(missing)}"
    return message


def _download_report_command(chat_id: str | int) -> str:
    run_folder = get_latest_run_folder()
    if not run_folder:
        return 'No report folders available yet.'

    zip_path = None
    try:
        send_chat_action(chat_id, action='upload_document')
        zip_path = zip_run_folder(run_folder)
        if send_telegram_document(chat_id, zip_path, caption=f'Latest report: {run_folder.name}'):
            return f'Sent zipped report folder:\n{run_folder.name}'
        return 'Could not send zipped report folder.'
    except Exception as error:
        _log_bot_exception('Download report command failed')
        return f'Download report failed: {type(error).__name__}: {error}'
    finally:
        if zip_path and zip_path.exists():
            try:
                zip_path.unlink()
            except OSError:
                pass


def _load_incident_history() -> list[dict]:
    path = config.INCIDENT_HISTORY_FILE
    if not path.exists():
        return []

    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except json.JSONDecodeError:
        return []

    return data if isinstance(data, list) else []


def _format_counter(counter: Counter) -> str:
    if not counter:
        return 'none'
    return ', '.join(f'{key}={value}' for key, value in counter.most_common(6))


def _format_pairs(items: list[Any]) -> str:
    if not items:
        return 'none'
    return ', '.join(f'{item[0]} ({item[1]})' for item in items)


def _format_dict(data: dict) -> str:
    if not data:
        return 'none'
    return ', '.join(f'{key}={value}' for key, value in data.items())


def _on_off(value: bool) -> str:
    return 'ON' if value else 'OFF'


def _is_cancel_text(text: str) -> bool:
    return text.strip().lower() in {'/cancel', 'cancel'}


def _cancel_action(chat_id: str | int) -> str:
    if clear_chat_state(chat_id):
        return 'Action cancelled.'
    return 'No active action to cancel.'


def _menu_command_map() -> dict[str, str]:
    return {
        'view list': '/blockedips',
        'add ip': '/blockip',
        'remove ip': '/unblockip',
        'run ir': '/start_ir',
        'stats': '/stats',
        'packet stats': '/packetstats',
        'status': '/status',
        'charts': '/charts',
        'latest charts': '/latestcharts',
        'download report': '/downloadreport',
        'cancel': '/cancel',
    }


def build_main_menu() -> dict:
    return {
        'keyboard': [
            [{'text': 'Status'}, {'text': 'Stats'}, {'text': 'Packet Stats'}],
            [{'text': 'Blocked IPs'}, {'text': 'Run IR'}],
            [{'text': 'Reports'}, {'text': 'Cancel'}],
        ],
        'resize_keyboard': True,
        'is_persistent': True,
        'one_time_keyboard': False,
    }


def build_blocked_ips_menu() -> dict:
    return {
        'keyboard': [
            [{'text': 'View List'}],
            [{'text': 'Add IP'}, {'text': 'Remove IP'}],
            [{'text': 'Back'}],
        ],
        'resize_keyboard': True,
        'is_persistent': True,
        'one_time_keyboard': False,
    }


def build_reports_menu() -> dict:
    return {
        'keyboard': [
            [{'text': 'Charts'}, {'text': 'Latest Charts'}],
            [{'text': 'Download Report'}],
            [{'text': 'Back'}],
        ],
        'resize_keyboard': True,
        'is_persistent': True,
        'one_time_keyboard': False,
    }


def build_menu_for_chat(chat_id: str | int) -> dict:
    return build_menu_for_state(get_chat_state(chat_id))


def build_menu_for_state(state: str | None) -> dict:
    if state in {BLOCKED_IPS_MENU, WAITING_FOR_BLOCK_IP, WAITING_FOR_UNBLOCK_IP}:
        return build_blocked_ips_menu()
    if state == REPORTS_MENU:
        return build_reports_menu()
    return build_main_menu()


def _main_keyboard() -> dict:
    return build_main_menu()


def _menu_title(menu: str) -> str:
    if menu == BLOCKED_IPS_MENU:
        return 'Blocked IPs'
    if menu == REPORTS_MENU:
        return 'Reports'
    return 'Main menu'


def _telegram_config_ready() -> bool:
    placeholders = {'your_bot_token_here'}
    return (
        bool(config.TELEGRAM_BOT_TOKEN)
        and config.TELEGRAM_BOT_TOKEN not in placeholders
    )


def _log_bot_exception(message: str) -> None:
    try:
        logger = setup_logger(config.REPORTS_DIR / 'telegram_bot.log')
        logger.exception(message)
    except Exception:
        pass


if __name__ == '__main__':
    run_bot()
