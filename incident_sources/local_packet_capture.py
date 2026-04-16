import json
import os
import socket
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

_MPLCONFIG_DIR = Path('/tmp/ir_automation_matplotlib')
_MPLCONFIG_DIR.mkdir(parents=True, exist_ok=True)
os.environ.setdefault('MPLCONFIGDIR', str(_MPLCONFIG_DIR))

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

try:
    from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP
except Exception:
    AsyncSniffer = None
    IP = None
    IPv6 = None
    TCP = None
    UDP = None


def load_blocked_ips(blocked_ips_path: str) -> Set[str]:
    path = Path(blocked_ips_path)
    if not path.exists():
        return set()

    blocked = set()
    for line in path.read_text(encoding='utf-8').splitlines():
        value = line.strip()
        if value and not value.startswith('#'):
            blocked.add(value)
    return blocked


def _safe_reverse_dns(ip_address: str) -> str:
    try:
        return socket.gethostbyaddr(ip_address)[0]
    except Exception:
        return 'unknown'


def _extract_packet_summary(packet: Any, blocked_ips: Set[str]) -> Optional[Dict[str, Any]]:
    src_ip = None
    dst_ip = None
    proto = 'OTHER'
    src_port = None
    dst_port = None

    if IP is not None and packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
    elif IPv6 is not None and packet.haslayer(IPv6):
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
    else:
        return None

    if TCP is not None and packet.haslayer(TCP):
        proto = 'TCP'
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
    elif UDP is not None and packet.haslayer(UDP):
        proto = 'UDP'
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)

    blocked_hit = dst_ip in blocked_ips

    return {
        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'src_port': src_port,
        'dst_port': dst_port,
        'protocol': proto,
        'length': len(packet),
        'blocked_hit': blocked_hit,
        'resolved_name': _safe_reverse_dns(dst_ip) if blocked_hit else 'unknown',
    }


def capture_live_packets(
    duration_seconds: int,
    packet_limit: int,
    blocked_ips_path: str,
    bpf_filter: str = 'ip',
    iface: Optional[str] = None,
) -> Dict[str, Any]:
    if AsyncSniffer is None:
        return {
            'enabled': False,
            'error': 'Scapy is not installed or could not be imported.',
            'packets': [],
            'summary': {},
            'incidents': [],
        }

    blocked_ips = load_blocked_ips(blocked_ips_path)
    summaries: List[Dict[str, Any]] = []

    def on_packet(packet: Any) -> None:
        summary = _extract_packet_summary(packet, blocked_ips)
        if summary:
            summaries.append(summary)

    sniffer = AsyncSniffer(
        iface=iface,
        filter=bpf_filter,
        prn=on_packet,
        store=False,
        count=packet_limit,
    )

    try:
        sniffer.start()
        sniffer.join(timeout=duration_seconds)
        try:
            sniffer.stop()
        except Exception:
            pass
    except Exception as exc:
        return {
            'enabled': False,
            'error': f'Packet capture failed: {exc}',
            'packets': [],
            'summary': {},
            'incidents': [],
        }

    blocked_hits = [p for p in summaries if p['blocked_hit']]
    dst_counter = Counter(p['dst_ip'] for p in summaries if p.get('dst_ip'))
    blocked_counter = Counter(p['dst_ip'] for p in blocked_hits if p.get('dst_ip'))
    proto_counter = Counter(p['protocol'] for p in summaries if p.get('protocol'))

    incidents = []
    seen = set()
    for hit in blocked_hits:
        key = (hit['dst_ip'], hit['protocol'], hit['dst_port'])
        if key in seen:
            continue
        seen.add(key)

        incidents.append({
            'incident_id': '',
            'type': 'blocked_ip_contact',
            'severity': 'high',
            'timestamp': hit['timestamp'],
            'details': (
                f"Live packet capture observed outbound traffic to blocked IP "
                f"{hit['dst_ip']} via {hit['protocol']}"
            ),
            'source': 'local_packet_capture',
            'status': 'new',
            'source_ip': hit['src_ip'],
            'destination_ip': hit['dst_ip'],
            'target': 'local_host',
            'src_port': hit['src_port'],
            'dst_port': hit['dst_port'],
            'protocol': hit['protocol'],
            'hostname': hit['resolved_name'],
        })

    summary = {
        'capture_enabled': True,
        'capture_duration_seconds': duration_seconds,
        'packet_limit': packet_limit,
        'total_packets_captured': len(summaries),
        'total_blocked_ip_hits': len(blocked_hits),
        'unique_destination_ips': len(dst_counter),
        'unique_blocked_destination_ips': len(blocked_counter),
        'top_destination_ips': dst_counter.most_common(10),
        'top_blocked_destination_ips': blocked_counter.most_common(10),
        'protocol_distribution': dict(proto_counter),
    }

    return {
        'enabled': True,
        'error': None,
        'packets': summaries,
        'summary': summary,
        'incidents': incidents,
    }


def write_packet_capture_artifacts(run_dir: str, packet_capture_result: Dict[str, Any]) -> None:
    run_path = Path(run_dir)
    charts_dir = run_path / 'charts'
    charts_dir.mkdir(parents=True, exist_ok=True)

    packets = packet_capture_result.get('packets', [])
    summary = packet_capture_result.get('summary', {})

    (run_path / 'packet_capture_packets.json').write_text(
        json.dumps(packets, indent=2),
        encoding='utf-8',
    )

    (run_path / 'packet_capture_summary.json').write_text(
        json.dumps(summary, indent=2),
        encoding='utf-8',
    )

    _write_packet_capture_text_report(run_path / 'packet_capture_report.txt', packets, summary)
    _generate_packet_capture_charts(charts_dir, packets)


def _write_packet_capture_text_report(report_path: Path, packets: List[Dict[str, Any]], summary: Dict[str, Any]) -> None:
    lines = []
    lines.append('=' * 70)
    lines.append('LIVE PACKET CAPTURE SUMMARY')
    lines.append('=' * 70)
    lines.append(f"Total packets captured: {summary.get('total_packets_captured', 0)}")
    lines.append(f"Blocked IP hits: {summary.get('total_blocked_ip_hits', 0)}")
    lines.append(f"Unique destination IPs: {summary.get('unique_destination_ips', 0)}")
    lines.append(f"Unique blocked destination IPs: {summary.get('unique_blocked_destination_ips', 0)}")
    lines.append('')
    lines.append('Top destination IPs:')
    for ip, count in summary.get('top_destination_ips', []):
        lines.append(f'  - {ip}: {count}')
    lines.append('')
    lines.append('Top blocked destination IPs:')
    for ip, count in summary.get('top_blocked_destination_ips', []):
        lines.append(f'  - {ip}: {count}')
    lines.append('')
    lines.append('Protocol distribution:')
    for proto, count in summary.get('protocol_distribution', {}).items():
        lines.append(f'  - {proto}: {count}')
    lines.append('')
    lines.append('Blocked-hit packet examples:')
    blocked_examples = [p for p in packets if p.get('blocked_hit')][:10]
    if not blocked_examples:
        lines.append('  - None')
    else:
        for packet in blocked_examples:
            lines.append(
                f"  - {packet['timestamp']} | {packet['src_ip']} -> {packet['dst_ip']} "
                f"| {packet['protocol']} | {packet['src_port']} -> {packet['dst_port']} "
                f"| len={packet['length']}"
            )
    report_path.write_text('\n'.join(lines), encoding='utf-8')


def _generate_packet_capture_charts(charts_dir: Path, packets: List[Dict[str, Any]]) -> None:
    if not packets:
        return

    dst_counter = Counter(p['dst_ip'] for p in packets if p.get('dst_ip'))
    blocked_counter = Counter(p['dst_ip'] for p in packets if p.get('blocked_hit') and p.get('dst_ip'))
    proto_counter = Counter(p['protocol'] for p in packets if p.get('protocol'))

    if dst_counter:
        items = dst_counter.most_common(10)
        labels = [item[0] for item in items]
        values = [item[1] for item in items]
        plt.figure(figsize=(10, 6))
        plt.bar(labels, values)
        plt.title('Top Destination IPs Seen in Packet Capture')
        plt.xlabel('Destination IP')
        plt.ylabel('Packet Count')
        plt.xticks(rotation=45, ha='right')
        plt.tight_layout()
        plt.savefig(charts_dir / 'packet_top_destination_ips.png')
        plt.close()

    if blocked_counter:
        items = blocked_counter.most_common(10)
        labels = [item[0] for item in items]
        values = [item[1] for item in items]
        plt.figure(figsize=(10, 6))
        plt.bar(labels, values)
        plt.title('Blocked IP Hits in Packet Capture')
        plt.xlabel('Blocked Destination IP')
        plt.ylabel('Packet Count')
        plt.xticks(rotation=45, ha='right')
        plt.tight_layout()
        plt.savefig(charts_dir / 'packet_blocked_ip_hits.png')
        plt.close()

    if proto_counter:
        labels = list(proto_counter.keys())
        values = list(proto_counter.values())
        plt.figure(figsize=(8, 6))
        plt.bar(labels, values)
        plt.title('Packet Protocol Distribution')
        plt.xlabel('Protocol')
        plt.ylabel('Packet Count')
        plt.tight_layout()
        plt.savefig(charts_dir / 'packet_protocol_distribution.png')
        plt.close()
