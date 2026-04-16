from datetime import datetime

import requests

from app.config import (
    ABUSEIPDB_API_KEY,
    ABUSEIPDB_TEST_IP,
    MAX_EXTERNAL_INCIDENTS,
    OTX_API_KEY,
)
from app.utils import current_timestamp, generate_incident_id


class ExternalFeedLoader:
    def __init__(self, logger) -> None:
        self.logger = logger

    def fetch_otx_indicators(self) -> list[dict]:
        if not OTX_API_KEY:
            self.logger.info('OTX API key not configured; skipping OTX fetch')
            return []

        url = 'https://otx.alienvault.com/api/v1/pulses/subscribed'
        headers = {'X-OTX-API-KEY': OTX_API_KEY}
        incidents: list[dict] = []

        try:
            response = requests.get(url, headers=headers, timeout=20)
            response.raise_for_status()
            data = response.json()
            pulses = data.get('results', [])[:MAX_EXTERNAL_INCIDENTS]

            for pulse in pulses:
                pulse_name = pulse.get('name', 'OTX Pulse')
                indicators = pulse.get('indicators', [])
                for indicator in indicators:
                    if indicator.get('type') != 'IPv4':
                        continue
                    incidents.append({
                        'incident_id': generate_incident_id(),
                        'type': 'malicious_ip',
                        'source_ip': indicator.get('indicator', ''),
                        'target': 'network',
                        'severity': 'high',
                        'timestamp': current_timestamp(),
                        'details': f"Flagged from OTX pulse: {pulse_name}",
                        'source': 'otx_feed',
                        'status': 'new',
                    })
                    if len(incidents) >= MAX_EXTERNAL_INCIDENTS:
                        return incidents
        except Exception as error:
            self.logger.warning(f'OTX fetch failed: {error}')

        return incidents

    def fetch_abuseipdb_incident(self) -> list[dict]:
        if not ABUSEIPDB_API_KEY:
            self.logger.info('AbuseIPDB API key not configured; skipping AbuseIPDB fetch')
            return []

        url = 'https://api.abuseipdb.com/api/v2/check'
        headers = {
            'Key': ABUSEIPDB_API_KEY,
            'Accept': 'application/json',
        }
        params = {
            'ipAddress': ABUSEIPDB_TEST_IP,
            'maxAgeInDays': 90,
            'verbose': True,
        }

        try:
            response = requests.get(url, headers=headers, params=params, timeout=20)
            response.raise_for_status()
            data = response.json().get('data', {})
            abuse_score = data.get('abuseConfidenceScore', 0)
            if abuse_score < 50:
                return []

            severity = 'critical' if abuse_score >= 80 else 'high'
            return [{
                'incident_id': generate_incident_id(),
                'type': 'malicious_ip',
                'source_ip': data.get('ipAddress', ABUSEIPDB_TEST_IP),
                'target': 'network',
                'severity': severity,
                'timestamp': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'),
                'details': f'AbuseIPDB confidence score: {abuse_score}',
                'source': 'abuseipdb',
                'status': 'new',
            }]
        except Exception as error:
            self.logger.warning(f'AbuseIPDB fetch failed: {error}')
            return []

    def load_external_incidents(self) -> list[dict]:
        incidents: list[dict] = []
        incidents.extend(self.fetch_otx_indicators())
        incidents.extend(self.fetch_abuseipdb_incident())
        return incidents
