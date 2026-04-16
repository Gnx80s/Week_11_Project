from dataclasses import dataclass
from pathlib import Path

from app.config import REPORTS_DIR
from app.utils import current_run_timestamp, ensure_dir


@dataclass
class RunContext:
    run_timestamp: str
    run_dir: Path
    charts_dir: Path
    log_file: Path
    incident_report_file: Path
    run_summary_file: Path
    processed_incidents_file: Path
    processed_incidents_csv_file: Path


def create_run_context() -> RunContext:
    run_timestamp = current_run_timestamp()
    run_dir = REPORTS_DIR / f'run_{run_timestamp}'
    charts_dir = run_dir / 'charts'
    ensure_dir(run_dir)
    ensure_dir(charts_dir)

    return RunContext(
        run_timestamp=run_timestamp,
        run_dir=run_dir,
        charts_dir=charts_dir,
        log_file=run_dir / 'ir_engine.log',
        incident_report_file=run_dir / 'incident_report.txt',
        run_summary_file=run_dir / 'run_summary.json',
        processed_incidents_file=run_dir / 'processed_incidents.json',
        processed_incidents_csv_file=run_dir / 'processed_incidents.csv',
    )
