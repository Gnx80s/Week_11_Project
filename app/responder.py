from app.config import BLOCKED_IPS_FILE, INCIDENT_HISTORY_CSV_FILE, INCIDENT_HISTORY_FILE, QUARANTINED_FILES_FILE
from app.utils import append_incident_to_csv, append_line, ensure_file, load_json_file, save_json_file


class Responder:
    def __init__(self, logger, run_context) -> None:
        self.logger = logger
        self.run_context = run_context

    def execute_action(self, action: str, incident: dict) -> str:
        action_map = {
            'log_incident': self.log_incident,
            'block_ip': self.block_ip,
            'quarantine_file': self.quarantine_file,
            'generate_report': self.generate_report,
            'preserve_evidence': self.preserve_evidence,
        }

        handler = action_map.get(action)
        if not handler:
            message = f'Unknown action skipped: {action}'
            self.logger.warning(message)
            return message

        return handler(incident)

    def log_incident(self, incident: dict) -> str:
        history = load_json_file(INCIDENT_HISTORY_FILE, [])
        history.append(incident)
        save_json_file(INCIDENT_HISTORY_FILE, history)
        append_incident_to_csv(INCIDENT_HISTORY_CSV_FILE, incident)
        return f"Incident {incident['incident_id']} saved to history"

    def block_ip(self, incident: dict) -> str:
        ip_to_block = incident.get('source_ip', '').strip() or incident.get('destination_ip', '').strip()
        if not ip_to_block:
            return 'No IP found; block_ip skipped'

        ensure_file(BLOCKED_IPS_FILE)
        existing_ips = {line.strip() for line in BLOCKED_IPS_FILE.read_text(encoding='utf-8').splitlines() if line.strip()}
        if ip_to_block in existing_ips:
            return f'IP already blocked: {ip_to_block}'

        append_line(BLOCKED_IPS_FILE, ip_to_block)
        return f'IP blocked: {ip_to_block}'

    def quarantine_file(self, incident: dict) -> str:
        file_path = incident.get('file_path', '').strip()
        if not file_path:
            return 'No file path found; quarantine_file skipped'

        append_line(QUARANTINED_FILES_FILE, file_path)
        return f'File quarantined: {file_path}'

    def generate_report(self, incident: dict) -> str:
        report_text = (
            f"Incident ID: {incident['incident_id']}\n"
            f"Type: {incident['type']}\n"
            f"Severity: {incident['severity']}\n"
            f"Source: {incident['source']}\n"
            f"Source IP: {incident.get('source_ip', 'N/A')}\n"
            f"Destination IP: {incident.get('destination_ip', 'N/A')}\n"
            f"Target: {incident.get('target', 'N/A')}\n"
            f"Process: {incident.get('process_name', 'N/A')}\n"
            f"Visit Count: {incident.get('visit_count', 1)}\n"
            f"File Path: {incident.get('file_path', 'N/A')}\n"
            f"Timestamp: {incident['timestamp']}\n"
            f"Details: {incident['details']}\n"
            f"Status: {incident.get('status', 'new')}\n"
            '------------------------------------------------------------\n'
        )
        append_line(self.run_context.incident_report_file, report_text)
        return f"Report updated for {incident['incident_id']}"

    def preserve_evidence(self, incident: dict) -> str:
        evidence_note = (
            f"[EVIDENCE] {incident['incident_id']} | "
            f"source={incident['source']} | "
            f"type={incident['type']} | "
            f"destination={incident.get('destination_ip', 'N/A')} | "
            f"process={incident.get('process_name', 'N/A')} | "
            f"timestamp={incident['timestamp']}"
        )
        append_line(self.run_context.incident_report_file, evidence_note)
        return f"Evidence note preserved for {incident['incident_id']}"
