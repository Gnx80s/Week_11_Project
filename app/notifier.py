import requests

from app.config import (
    ALERT_SEVERITIES,
    TELEGRAM_BOT_TOKEN,
    TELEGRAM_CHAT_ID,
    TELEGRAM_ENABLED,
)


def send_telegram_alert(message: str) -> str:
    if not TELEGRAM_ENABLED:
        print(message)
        return 'Telegram disabled; alert printed to console'

    if not _telegram_config_ready():
        return 'Telegram not sent: bot token or chat ID missing'

    url = f'https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage'
    payload = {
        'chat_id': TELEGRAM_CHAT_ID,
        'text': message,
    }

    try:
        response = requests.post(url, data=payload, timeout=10)
        response_data = response.json()
    except requests.exceptions.RequestException as error:
        return f'Telegram failed: network error: {error}'
    except ValueError:
        return 'Telegram failed: invalid API response'

    if response.status_code != 200 or not response_data.get('ok'):
        description = response_data.get('description', 'unknown Telegram API error')
        return f'Telegram failed: {description}'

    message_id = response_data.get('result', {}).get('message_id', 'unknown')
    return f'Telegram sent successfully: message_id={message_id}'


def test_telegram() -> str:
    return send_telegram_alert('Test message from IR Automation system')


def _telegram_config_ready() -> bool:
    placeholder_values = {'your_bot_token_here', 'your_chat_id_here'}
    return (
        bool(TELEGRAM_BOT_TOKEN)
        and bool(TELEGRAM_CHAT_ID)
        and TELEGRAM_BOT_TOKEN not in placeholder_values
        and TELEGRAM_CHAT_ID not in placeholder_values
    )


class Notifier:
    def __init__(self, logger) -> None:
        self.logger = logger

    def format_message(self, incident: dict, actions_taken: list[str]) -> str:
        action_summary = self._format_action_summary(actions_taken)
        destination_ip = incident.get('destination_ip') or 'N/A'
        source_ip = incident.get('source_ip') or 'N/A'

        return (
            f"[{incident['severity'].upper()}] IR ALERT 🚨\n"
            f"Type: {incident['type']}\n"
            f"Source IP: {source_ip}\n"
            f"Destination IP: {destination_ip}\n"
            f"Time: {incident['timestamp']}\n"
            f"Action: {action_summary}"
        )

    def should_send_alert(self, incident: dict) -> bool:
        return incident.get('severity') in ALERT_SEVERITIES

    def send_alert(self, incident: dict, actions_taken: list[str]) -> str:
        message = self.format_message(incident, actions_taken)
        result = send_telegram_alert(message)

        if result.startswith('Telegram sent successfully'):
            self.logger.info(result)
        else:
            self.logger.warning(result)

        return result

    def _format_action_summary(self, actions_taken: list[str]) -> str:
        if not actions_taken:
            return 'No actions taken'

        labels = []
        for action in actions_taken:
            if action.startswith('Incident ') and action.endswith(' saved to history'):
                labels.append('Logged')
            elif action.startswith('Report updated for '):
                labels.append('Report Generated')
            elif action.startswith('Evidence note preserved for '):
                labels.append('Evidence Preserved')
            elif action.startswith('IP already blocked:'):
                labels.append('IP Already Blocked')
            elif action.startswith('IP blocked:'):
                labels.append('IP Blocked')
            elif action.startswith('File quarantined:'):
                labels.append('File Quarantined')
            else:
                labels.append(action.split(':', 1)[0].strip())

        unique_labels = []
        for label in labels:
            if label not in unique_labels:
                unique_labels.append(label)

        return ' + '.join(unique_labels)
