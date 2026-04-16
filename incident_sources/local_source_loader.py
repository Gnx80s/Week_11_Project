from collections import Counter

from app.config import (
    BLOCKED_IPS_FILE,
    BRUTE_FORCE_REPEAT_THRESHOLD,
    INCIDENT_HISTORY_FILE,
    SAMPLE_INCIDENTS_FILE,
    WATCHLIST_IPS_FILE,
)
from app.utils import current_timestamp, generate_incident_id, load_json_file, read_lines


class LocalSourceLoader:
    def __init__(self, logger) -> None:
        self.logger = logger

    def load_sample_incidents(self) -> list[dict]:
        incidents = load_json_file(SAMPLE_INCIDENTS_FILE, [])
        for incident in incidents:
            incident.setdefault('source', 'manual_test')
            incident.setdefault('status', 'new')
        return incidents

    def load_watchlist_incidents(self) -> list[dict]:
        watchlist_ips = read_lines(WATCHLIST_IPS_FILE)
        blocked_ips = set(read_lines(BLOCKED_IPS_FILE))
        incidents = []

        for ip in watchlist_ips:
            if ip in blocked_ips:
                continue
            incidents.append({
                'incident_id': generate_incident_id(),
                'type': 'malicious_ip',
                'source_ip': ip,
                'target': 'network',
                'severity': 'high',
                'timestamp': current_timestamp(),
                'details': 'IP found in local watchlist',
                'source': 'local_watchlist',
                'status': 'new',
            })
        return incidents

    def load_repeat_offender_incidents(self) -> list[dict]:
        history = load_json_file(INCIDENT_HISTORY_FILE, [])
        source_ip_counter = Counter()

        for incident in history:
            source_ip = incident.get('source_ip')
            if source_ip:
                source_ip_counter[source_ip] += 1

        incidents = []
        for source_ip, count in source_ip_counter.items():
            if count >= BRUTE_FORCE_REPEAT_THRESHOLD:
                incidents.append({
                    'incident_id': generate_incident_id(),
                    'type': 'brute_force',
                    'source_ip': source_ip,
                    'target': 'ssh',
                    'severity': 'medium',
                    'timestamp': current_timestamp(),
                    'details': f'Repeated source detected {count} times in incident history',
                    'source': 'local_history',
                    'status': 'new',
                })
        return incidents

    def load_local_incidents(self) -> list[dict]:
        incidents: list[dict] = []
        incidents.extend(self.load_sample_incidents())
        incidents.extend(self.load_watchlist_incidents())
        incidents.extend(self.load_repeat_offender_incidents())
        return incidents
