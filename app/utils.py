import csv
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from app.config import TIME_FORMAT

INCIDENT_CSV_HEADERS = [
    'incident_id',
    'timestamp',
    'type',
    'severity',
    'source',
    'status',
    'source_ip',
    'destination_ip',
    'target',
    'details',
]


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def ensure_file(path: Path, default_content: str = '') -> None:
    ensure_parent(path)
    if not path.exists():
        path.write_text(default_content, encoding='utf-8')


def current_timestamp() -> str:
    return datetime.now().strftime(TIME_FORMAT)


def current_run_timestamp() -> str:
    return datetime.now().strftime('%Y%m%d_%H%M%S')


def generate_incident_id() -> str:
    return f"IR-{datetime.now().year}-{uuid.uuid4().hex[:8].upper()}"


def load_json_file(path: Path, default: Any) -> Any:
    ensure_file(path, json.dumps(default, indent=2) if isinstance(default, (list, dict)) else str(default))
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except json.JSONDecodeError:
        return default


def save_json_file(path: Path, data: Any) -> None:
    ensure_parent(path)
    path.write_text(json.dumps(data, indent=2), encoding='utf-8')


def ensure_csv_file_exists(path: Path, headers: list[str]) -> None:
    ensure_parent(path)
    if not path.exists() or path.stat().st_size == 0:
        with path.open('w', newline='', encoding='utf-8') as file:
            writer = csv.DictWriter(file, fieldnames=headers)
            writer.writeheader()


def normalize_incident_for_csv(incident: dict) -> dict:
    return {
        header: _format_csv_value(incident.get(header, ''))
        for header in INCIDENT_CSV_HEADERS
    }


def append_incident_to_csv(path: Path, incident: dict) -> None:
    ensure_csv_file_exists(path, INCIDENT_CSV_HEADERS)
    with path.open('a', newline='', encoding='utf-8') as file:
        writer = csv.DictWriter(file, fieldnames=INCIDENT_CSV_HEADERS)
        writer.writerow(normalize_incident_for_csv(incident))


def export_incidents_to_csv(path: Path, incidents: list[dict]) -> None:
    ensure_parent(path)
    with path.open('w', newline='', encoding='utf-8') as file:
        writer = csv.DictWriter(file, fieldnames=INCIDENT_CSV_HEADERS)
        writer.writeheader()
        for incident in incidents:
            writer.writerow(normalize_incident_for_csv(incident))


def _format_csv_value(value: Any) -> str:
    if value is None:
        return ''
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def read_lines(path: Path) -> list[str]:
    ensure_file(path)
    lines = []
    for line in path.read_text(encoding='utf-8').splitlines():
        value = line.strip()
        if value and not value.startswith('#'):
            lines.append(value)
    return lines


def append_line(path: Path, text: str) -> None:
    ensure_parent(path)
    with path.open('a', encoding='utf-8') as file:
        file.write(text + '\n')


def normalize_severity(value: str | None) -> str:
    if not value:
        return 'medium'
    value = value.strip().lower()
    mapping = {
        'info': 'low',
        'warning': 'medium',
        'moderate': 'medium',
        'severe': 'high',
    }
    return mapping.get(value, value)


def ensure_directory(path: str) -> None:
    Path(path).mkdir(parents=True, exist_ok=True)


def append_text_file(file_path: str, text: str) -> None:
    with open(file_path, "a", encoding="utf-8") as file:
        file.write(text + "\n")
