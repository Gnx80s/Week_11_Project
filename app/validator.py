from app.config import SUPPORTED_INCIDENT_TYPES, SUPPORTED_SEVERITIES


def validate_incident(incident: dict) -> tuple[bool, str]:
    required_fields = ['incident_id', 'type', 'severity', 'timestamp', 'details', 'source']

    for field in required_fields:
        if not incident.get(field):
            return False, f"Missing required field: {field}"

    if incident['type'] not in SUPPORTED_INCIDENT_TYPES:
        return False, f"Unsupported incident type: {incident['type']}"

    if incident['severity'] not in SUPPORTED_SEVERITIES:
        return False, f"Invalid severity: {incident['severity']}"

    if incident['type'] in {'malicious_ip', 'brute_force', 'port_scan'} and not incident.get('source_ip'):
        return False, 'source_ip is required for network incidents'

    if incident['type'] == 'blocked_ip_contact' and not incident.get('destination_ip'):
        return False, 'destination_ip is required for blocked_ip_contact incidents'

    if incident['type'] == 'suspicious_file' and not incident.get('file_path'):
        return False, 'file_path is required for suspicious_file incidents'

    return True, 'valid'
