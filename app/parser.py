from copy import deepcopy
from typing import Any

from app.utils import current_timestamp, generate_incident_id, normalize_severity


FIELD_ALIASES = {
    'src_ip': 'source_ip',
    'ip': 'source_ip',
    'ip_address': 'source_ip',
    'service': 'target',
    'message': 'details',
    'description': 'details',
    'incident_type': 'type',
    'dest_ip': 'destination_ip',
    'remote_ip': 'destination_ip',
}

OPTIONAL_FIELDS_TO_KEEP = {
    'src_port',
    'dst_port',
    'protocol',
    'hostname',
}


def parse_incident(raw_incident: dict[str, Any], default_source: str = 'unknown') -> dict[str, Any]:
    incident = deepcopy(raw_incident)

    for old_key, new_key in FIELD_ALIASES.items():
        if old_key in incident and new_key not in incident:
            incident[new_key] = incident.pop(old_key)

    normalized = {
        'incident_id': incident.get('incident_id') or generate_incident_id(),
        'type': str(incident.get('type', '')).strip().lower(),
        'source_ip': incident.get('source_ip', ''),
        'destination_ip': incident.get('destination_ip', ''),
        'target': incident.get('target', 'unknown'),
        'severity': normalize_severity(incident.get('severity')),
        'timestamp': incident.get('timestamp') or current_timestamp(),
        'details': incident.get('details', 'No details provided.'),
        'source': incident.get('source', default_source),
        'status': incident.get('status', 'new'),
        'file_path': incident.get('file_path', ''),
        'process_name': incident.get('process_name', ''),
        'visit_count': int(incident.get('visit_count', 1) or 1),
    }

    for field in OPTIONAL_FIELDS_TO_KEEP:
        if field in incident:
            normalized[field] = incident[field]

    return normalized
