import socket
import time
from collections import Counter

from app.config import (
    BLOCKED_IP_ALERT_COOLDOWN,
    BLOCKED_IPS_FILE,
    LOCAL_TRAFFIC_MONITOR_ENABLED,
    TRAFFIC_MONITOR_INTERVAL,
    TRAFFIC_MONITOR_SNAPSHOTS,
)
from app.utils import current_timestamp, generate_incident_id, read_lines

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None


class LocalTrafficMonitor:
    def __init__(self, logger) -> None:
        self.logger = logger
        self.last_alert_times: dict[str, float] = {}

    def collect_incidents(self) -> list[dict]:
        if not LOCAL_TRAFFIC_MONITOR_ENABLED:
            self.logger.info('Local traffic monitor disabled in configuration')
            return []

        if psutil is None:
            self.logger.warning('psutil is not installed; local traffic monitor skipped')
            return []

        blocked_ips = set(read_lines(BLOCKED_IPS_FILE))
        if not blocked_ips:
            self.logger.info('Blocked IP list is empty; local traffic monitor found nothing to compare')
            return []

        snapshots = []
        for index in range(max(1, TRAFFIC_MONITOR_SNAPSHOTS)):
            snapshots.extend(self._capture_connections(blocked_ips))
            if index < max(1, TRAFFIC_MONITOR_SNAPSHOTS) - 1:
                time.sleep(max(1, TRAFFIC_MONITOR_INTERVAL))

        grouped = {}
        for item in snapshots:
            key = item['destination_ip']
            group = grouped.setdefault(key, {'count': 0, 'processes': Counter()})
            group['count'] += 1
            if item.get('process_name'):
                group['processes'][item['process_name']] += 1

        incidents = []
        now = time.time()
        for destination_ip, info in grouped.items():
            if not self._cooldown_passed(destination_ip, now):
                continue

            top_process = info['processes'].most_common(1)[0][0] if info['processes'] else 'unknown'
            incidents.append({
                'incident_id': generate_incident_id(),
                'type': 'blocked_ip_contact',
                'source_ip': self._get_host_ip(),
                'destination_ip': destination_ip,
                'target': 'local_host',
                'severity': 'high',
                'timestamp': current_timestamp(),
                'details': f'Outbound connection matched blocked IP watchlist {info["count"]} time(s) during monitoring window',
                'source': 'local_traffic_monitor',
                'status': 'new',
                'process_name': top_process,
                'visit_count': info['count'],
            })
            self.last_alert_times[destination_ip] = now

        return incidents

    def _capture_connections(self, blocked_ips: set[str]) -> list[dict]:
        hits = []
        for conn in psutil.net_connections(kind='inet'):
            try:
                if not conn.raddr:
                    continue
                destination_ip = conn.raddr.ip
                if destination_ip not in blocked_ips:
                    continue
                process_name = self._get_process_name(conn.pid)
                hits.append({'destination_ip': destination_ip, 'process_name': process_name})
            except Exception:
                continue
        return hits

    def _get_process_name(self, pid: int | None) -> str:
        if not pid:
            return 'unknown'
        try:
            return psutil.Process(pid).name()
        except Exception:
            return 'unknown'

    def _get_host_ip(self) -> str:
        try:
            hostname = socket.gethostname()
            return socket.gethostbyname(hostname)
        except Exception:
            return '127.0.0.1'

    def _cooldown_passed(self, destination_ip: str, now: float) -> bool:
        previous = self.last_alert_times.get(destination_ip)
        if previous is None:
            return True
        return now - previous >= BLOCKED_IP_ALERT_COOLDOWN
