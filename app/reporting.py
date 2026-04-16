import os
from collections import Counter
from pathlib import Path

from app.utils import export_incidents_to_csv, save_json_file


_MPLCONFIG_DIR = Path('/tmp/ir_automation_matplotlib')
_MPLCONFIG_DIR.mkdir(parents=True, exist_ok=True)
os.environ.setdefault('MPLCONFIGDIR', str(_MPLCONFIG_DIR))

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


class ReportGenerator:
    def __init__(self, logger, run_context) -> None:
        self.logger = logger
        self.run_context = run_context

    def generate_all(self, processed_incidents: list[dict]) -> dict:
        save_json_file(self.run_context.processed_incidents_file, processed_incidents)
        export_incidents_to_csv(self.run_context.processed_incidents_csv_file, processed_incidents)

        summary = self.build_summary(processed_incidents)
        save_json_file(self.run_context.run_summary_file, summary)

        self.write_summary_text(summary)
        self.generate_visuals(processed_incidents)
        return summary

    def build_summary(self, processed_incidents: list[dict]) -> dict:
        type_counts = Counter(item['type'] for item in processed_incidents)
        severity_counts = Counter(item['severity'] for item in processed_incidents)
        status_counts = Counter(item['status'] for item in processed_incidents)
        source_counts = Counter(item['source'] for item in processed_incidents)
        destination_counts = Counter(item.get('destination_ip') for item in processed_incidents if item.get('destination_ip'))
        process_counts = Counter(item.get('process_name') for item in processed_incidents if item.get('process_name'))
        blocked_contact_counts = Counter(
            item.get('destination_ip') for item in processed_incidents if item['type'] == 'blocked_ip_contact' and item.get('destination_ip')
        )
        total_visit_count = sum(int(item.get('visit_count', 1) or 1) for item in processed_incidents if item['type'] == 'blocked_ip_contact')
        telegram_sent_count = sum(
            1
            for item in processed_incidents
            if item.get('telegram_result', '').startswith('Telegram sent successfully')
        )

        action_counts = Counter()
        for item in processed_incidents:
            for action in item.get('actions_taken', []):
                action_counts[self._format_action_label(action)] += 1

        return {
            'run_timestamp': self.run_context.run_timestamp,
            'total_incidents': len(processed_incidents),
            'types': dict(type_counts),
            'severities': dict(severity_counts),
            'statuses': dict(status_counts),
            'sources': dict(source_counts),
            'actions': dict(action_counts),
            'top_destination_ips': dict(destination_counts.most_common(10)),
            'blocked_ip_contacts': dict(blocked_contact_counts.most_common(10)),
            'top_processes': dict(process_counts.most_common(10)),
            'blocked_ip_contact_total_visits': total_visit_count,
            'telegram_sent_count': telegram_sent_count,
            'report_folder': str(self.run_context.run_dir),
        }

    def write_summary_text(self, summary: dict) -> None:
        summary_text = (
            f"IR Automation Run Summary\n"
            f"Run Timestamp: {summary['run_timestamp']}\n"
            f"Total Incidents: {summary['total_incidents']}\n"
            f"Telegram Alerts Sent Successfully: {summary['telegram_sent_count']}\n"
            f"Blocked IP Contact Visits: {summary['blocked_ip_contact_total_visits']}\n"
            f"Report Folder: {summary['report_folder']}\n\n"
            f"Incident Types: {summary['types']}\n"
            f"Severity Counts: {summary['severities']}\n"
            f"Status Counts: {summary['statuses']}\n"
            f"Source Counts: {summary['sources']}\n"
            f"Action Counts: {summary['actions']}\n"
            f"Top Destination IPs: {summary['top_destination_ips']}\n"
            f"Blocked IP Contact IPs: {summary['blocked_ip_contacts']}\n"
            f"Top Processes: {summary['top_processes']}\n\n"
            f"Generated Files:\n"
            f"- incident_report.txt\n"
            f"- processed_incidents.json\n"
            f"- processed_incidents.csv\n"
            f"- run_summary.json\n"
            f"- ir_engine.log\n"
            f"- charts/incidents_by_type.png\n"
            f"- charts/incidents_by_severity.png\n"
            f"- charts/actions_taken.png\n"
            f"- charts/top_destination_ips.png\n"
            f"- charts/blocked_ip_hits.png\n"
            f"- charts/top_processes.png\n"
        )
        (self.run_context.run_dir / 'run_summary.txt').write_text(summary_text, encoding='utf-8')

    def generate_visuals(self, processed_incidents: list[dict]) -> None:
        self._plot_counter(
            Counter(item['type'] for item in processed_incidents),
            'Incidents by Type',
            self.run_context.charts_dir / 'incidents_by_type.png',
            'Incident Type',
            'Count',
        )
        self._plot_counter(
            Counter(item['severity'] for item in processed_incidents),
            'Incidents by Severity',
            self.run_context.charts_dir / 'incidents_by_severity.png',
            'Severity',
            'Count',
        )

        action_counter = Counter()
        for item in processed_incidents:
            for action in item.get('actions_taken', []):
                action_counter[self._format_action_label(action)] += 1
        self._plot_counter(
            action_counter,
            'Actions Taken',
            self.run_context.charts_dir / 'actions_taken.png',
            'Count',
            'Action',
            limit=10,
            horizontal=True,
        )

        destination_counts = Counter(item.get('destination_ip') for item in processed_incidents if item.get('destination_ip'))
        self._plot_counter(
            destination_counts,
            'Top Destination IPs Seen',
            self.run_context.charts_dir / 'top_destination_ips.png',
            'Destination IP',
            'Connections/Incidents',
            limit=10,
        )

        blocked_contact_counts = Counter(
            item.get('destination_ip') for item in processed_incidents if item['type'] == 'blocked_ip_contact' and item.get('destination_ip')
        )
        self._plot_counter(
            blocked_contact_counts,
            'Blocked IP Contact Hits',
            self.run_context.charts_dir / 'blocked_ip_hits.png',
            'Blocked Destination IP',
            'Hit Count',
            limit=10,
        )

        process_counts = Counter(item.get('process_name') for item in processed_incidents if item.get('process_name'))
        self._plot_counter(
            process_counts,
            'Processes Involved in Blocked IP Contacts',
            self.run_context.charts_dir / 'top_processes.png',
            'Process Name',
            'Count',
            limit=10,
        )

    def _format_action_label(self, action: str) -> str:
        action = action.strip()
        if action.startswith('Incident ') and action.endswith(' saved to history'):
            return 'Saved to history'
        if action.startswith('Report updated for '):
            return 'Report updated'
        if action.startswith('Evidence note preserved for '):
            return 'Evidence preserved'
        if action.startswith('IP already blocked:'):
            return 'IP already blocked'
        if action.startswith('IP blocked:'):
            return 'IP blocked'
        if action.startswith('File quarantined:'):
            return 'File quarantined'
        return action.split(':', 1)[0].split(';', 1)[0].strip()

    def _plot_counter(
        self,
        counter: Counter,
        title: str,
        output_path,
        xlabel: str,
        ylabel: str,
        limit: int | None = None,
        horizontal: bool = False,
    ) -> None:
        items = counter.most_common(limit) if limit else list(counter.items())
        if horizontal:
            items = list(reversed(items))

        labels = [str(label) for label, _ in items] or ['none']
        values = [value for _, value in items] or [0]

        if horizontal:
            plt.figure(figsize=(10, max(4, len(labels) * 0.55 + 1.5)))
            bars = plt.barh(labels, values)
            plt.bar_label(bars, padding=4)
            plt.xlim(0, max(values) + 1)
        else:
            plt.figure(figsize=(9, 5))
            plt.bar(labels, values)
            plt.xticks(rotation=25, ha='right')

        plt.title(title)
        plt.xlabel(xlabel)
        plt.ylabel(ylabel)
        plt.tight_layout()
        plt.savefig(output_path)
        plt.close()
