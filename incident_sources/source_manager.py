from datetime import datetime, timedelta

from app.config import DEDUP_MINUTES, TIME_FORMAT
from app.parser import parse_incident
from app.validator import validate_incident
from incident_sources.external_feed_loader import ExternalFeedLoader
from incident_sources.local_source_loader import LocalSourceLoader
from incident_sources.local_traffic_monitor import LocalTrafficMonitor


class SourceManager:
    def __init__(self, logger) -> None:
        self.logger = logger
        self.external_loader = ExternalFeedLoader(logger)
        self.local_loader = LocalSourceLoader(logger)
        self.local_traffic_monitor = LocalTrafficMonitor(logger)

    def collect_raw_incidents(self) -> list[dict]:
        raw_incidents = []
        raw_incidents.extend(self.external_loader.load_external_incidents())
        raw_incidents.extend(self.local_loader.load_local_incidents())
        raw_incidents.extend(self.local_traffic_monitor.collect_incidents())
        return raw_incidents

    def prepare_incidents(self, raw_incidents: list[dict]) -> list[dict]:
        parsed_incidents = [parse_incident(item, item.get('source', 'unknown')) for item in raw_incidents]
        valid_incidents = []
        for incident in parsed_incidents:
            is_valid, message = validate_incident(incident)
            if is_valid:
                valid_incidents.append(incident)
            else:
                self.logger.warning(f"Invalid incident skipped: {message} | {incident}")

        return self.deduplicate_incidents(valid_incidents)

    def load_all_incidents(self) -> list[dict]:
        return self.prepare_incidents(self.collect_raw_incidents())

    def deduplicate_incidents(self, incidents: list[dict]) -> list[dict]:
        deduped: list[dict] = []
        for incident in sorted(incidents, key=lambda item: item['timestamp']):
            duplicate_found = False
            for existing in deduped:
                same_type = incident['type'] == existing['type']
                same_source_ip = incident.get('source_ip') == existing.get('source_ip')
                same_destination_ip = incident.get('destination_ip') and incident.get('destination_ip') == existing.get('destination_ip')
                same_file = incident.get('file_path') and incident.get('file_path') == existing.get('file_path')
                recent = self.is_within_window(incident['timestamp'], existing['timestamp'])
                if same_type and recent and (same_source_ip or same_destination_ip or same_file):
                    duplicate_found = True
                    break
            if not duplicate_found:
                deduped.append(incident)
        return deduped

    def is_within_window(self, first_timestamp: str, second_timestamp: str) -> bool:
        first = datetime.strptime(first_timestamp, TIME_FORMAT)
        second = datetime.strptime(second_timestamp, TIME_FORMAT)
        return abs(first - second) <= timedelta(minutes=DEDUP_MINUTES)
