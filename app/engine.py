from app.logger import log_event
from app.notifier import Notifier
from app.playbook_manager import PlaybookManager
from app.responder import Responder


class IREngine:
    def __init__(self, logger, run_context) -> None:
        self.logger = logger
        self.run_context = run_context
        self.playbook_manager = PlaybookManager()
        self.responder = Responder(logger, run_context)
        self.notifier = Notifier(logger)

    def process_incident(self, incident: dict) -> dict:
        log_event(self.logger, 'info', f"Processing incident {incident['incident_id']}")
        incident['status'] = 'processing'

        playbook = self.playbook_manager.get_playbook(incident['type'])
        actions = playbook.get('actions', [])
        actions_taken: list[str] = []

        for action in actions:
            if action == 'send_telegram':
                continue
            result = self.responder.execute_action(action, incident)
            actions_taken.append(result)
            log_event(self.logger, 'info', result)

        telegram_result = 'Telegram alert not required'
        if self.notifier.should_send_alert(incident):
            telegram_result = self.notifier.send_alert(incident, actions_taken)

        incident['status'] = 'resolved'
        result = {
            'incident_id': incident['incident_id'],
            'type': incident['type'],
            'severity': incident['severity'],
            'source': incident['source'],
            'source_ip': incident.get('source_ip', ''),
            'destination_ip': incident.get('destination_ip', ''),
            'target': incident.get('target', ''),
            'file_path': incident.get('file_path', ''),
            'process_name': incident.get('process_name', ''),
            'visit_count': incident.get('visit_count', 1),
            'timestamp': incident['timestamp'],
            'details': incident['details'],
            'status': incident['status'],
            'actions_taken': actions_taken,
            'telegram_result': telegram_result,
        }
        log_event(self.logger, 'info', f"Incident {incident['incident_id']} completed")
        return result
