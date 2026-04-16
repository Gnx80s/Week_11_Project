from app import config
from app.engine import IREngine
from app.logger import log_event, setup_logger
from app.reporting import ReportGenerator
from app.run_context import create_run_context
from incident_sources.local_packet_capture import (
    capture_live_packets,
    write_packet_capture_artifacts,
)
from incident_sources.source_manager import SourceManager


def _notify_progress(progress_callback, message: str) -> None:
    if progress_callback:
        progress_callback(message)


def append_packet_section_to_incident_report(run_context, packet_capture_result: dict) -> None:
    packet_summary = packet_capture_result.get('summary', {})

    with open(run_context.incident_report_file, 'a', encoding='utf-8') as report:
        report.write('\n')
        report.write('=' * 70 + '\n')
        report.write('LIVE PACKET CAPTURE SECTION\n')
        report.write('=' * 70 + '\n')
        report.write(f"Capture enabled: {packet_capture_result.get('enabled', False)}\n")

        if packet_capture_result.get('error'):
            report.write(f"Capture error: {packet_capture_result.get('error')}\n")
            return

        report.write(f"Packets captured: {packet_summary.get('total_packets_captured', 0)}\n")
        report.write(f"Blocked IP hits: {packet_summary.get('total_blocked_ip_hits', 0)}\n")
        report.write(f"Unique destination IPs: {packet_summary.get('unique_destination_ips', 0)}\n")
        report.write(
            f"Unique blocked destination IPs: "
            f"{packet_summary.get('unique_blocked_destination_ips', 0)}\n"
        )

        report.write('\nTop destination IPs:\n')
        for ip, count in packet_summary.get('top_destination_ips', []):
            report.write(f'  - {ip}: {count}\n')

        report.write('\nTop blocked destination IPs:\n')
        for ip, count in packet_summary.get('top_blocked_destination_ips', []):
            report.write(f'  - {ip}: {count}\n')

        report.write('\nProtocol distribution:\n')
        for proto, count in packet_summary.get('protocol_distribution', {}).items():
            report.write(f'  - {proto}: {count}\n')


def run_ir_pipeline(show_console: bool = False, progress_callback=None) -> dict:
    try:
        return _run_ir_pipeline_once(show_console, progress_callback)
    except Exception as error:
        return _build_pipeline_error_result(error, show_console)


def _run_ir_pipeline_once(show_console: bool = False, progress_callback=None) -> dict:
    # 1. create run folder
    run_context = create_run_context()
    logger = setup_logger(run_context.log_file)

    log_event(logger, 'info', '=' * 70)
    log_event(logger, 'info', 'IR Automation Engine Started')
    log_event(logger, 'info', f'Report folder: {run_context.run_dir}')
    log_event(logger, 'info', '=' * 70)

    source_manager = SourceManager(logger)
    engine = IREngine(logger, run_context)
    report_generator = ReportGenerator(logger, run_context)

    # 2. fetch external/local incidents
    _notify_progress(progress_callback, 'Fetching threat feeds...')
    raw_source_incidents = source_manager.collect_raw_incidents()
    log_event(
        logger,
        'info',
        f'Step 2 complete: fetched {len(raw_source_incidents)} raw incident(s) from external/local sources',
    )

    # 3. capture live packets for configured window, default 15 seconds
    packet_capture_result = {
        'enabled': False,
        'error': None,
        'packets': [],
        'summary': {},
        'incidents': [],
    }

    if config.PACKET_CAPTURE_ENABLED:
        _notify_progress(progress_callback, 'Analyzing traffic...')
        if show_console:
            print(f'[INFO] Starting live packet capture window ({config.PACKET_CAPTURE_DURATION}s)...', flush=True)
        packet_capture_result = capture_live_packets(
            duration_seconds=config.PACKET_CAPTURE_DURATION,
            packet_limit=config.PACKET_CAPTURE_LIMIT,
            blocked_ips_path=str(config.BLOCKED_IPS_PATH),
            bpf_filter=config.PACKET_CAPTURE_FILTER,
            iface=config.PACKET_CAPTURE_INTERFACE,
        )

        if packet_capture_result.get('enabled'):
            summary = packet_capture_result.get('summary', {})
            log_event(
                logger,
                'info',
                'Packet capture complete | '
                f"Packets: {summary.get('total_packets_captured', 0)} | "
                f"Blocked hits: {summary.get('total_blocked_ip_hits', 0)}",
            )
            write_packet_capture_artifacts(str(run_context.run_dir), packet_capture_result)
        else:
            log_event(
                logger,
                'warning',
                f"Packet capture unavailable: {packet_capture_result.get('error')}",
            )
    else:
        log_event(logger, 'info', 'Packet capture is disabled in configuration')

    # 4. merge packet incidents with feed incidents
    raw_incidents = []
    raw_incidents.extend(raw_source_incidents)
    raw_incidents.extend(packet_capture_result.get('incidents', []))
    log_event(
        logger,
        'info',
        f'Step 4 complete: merged {len(raw_incidents)} raw incident(s) before parsing/validation',
    )

    # 5. parse + validate
    incidents = source_manager.prepare_incidents(raw_incidents)
    log_event(
        logger,
        'info',
        f'Step 5 complete: {len(incidents)} valid incident(s) ready after parsing, validation, and deduplication',
    )

    if not incidents:
        log_event(logger, 'warning', 'No incidents found to process')
        summary = report_generator.generate_all([])
        append_packet_section_to_incident_report(run_context, packet_capture_result)
        if show_console:
            print(f'Run folder created: {run_context.run_dir}')
            print(f'Summary file: {run_context.run_summary_file}')
            print(f'Processed incidents CSV: {run_context.processed_incidents_csv_file}')
            print(summary)
        return _build_pipeline_result(run_context, summary, packet_capture_result)

    # 6. run IR engine
    _notify_progress(progress_callback, 'Processing incidents...')
    processed_incidents = []
    for incident in incidents:
        result = engine.process_incident(incident)
        processed_incidents.append(result)
        if show_console:
            print('-' * 70)
            print(f"Incident ID: {result['incident_id']}")
            print(f"Type: {result['type']}")
            print(f"Severity: {result['severity']}")
            print(f"Status: {result['status']}")
            print('Actions Taken:')
            for action in result['actions_taken']:
                print(f' - {action}')
            print(f"Telegram Alert Result: {result['telegram_result']}")

    # 7. write reports + charts
    _notify_progress(progress_callback, 'Generating reports...')
    _notify_progress(progress_callback, 'Generating charts...')
    summary = report_generator.generate_all(processed_incidents)
    append_packet_section_to_incident_report(run_context, packet_capture_result)
    log_event(logger, 'info', 'IR Automation run completed successfully')

    if show_console:
        print('=' * 70)
        print(f'Run folder created: {run_context.run_dir}')
        print(f'Incident report: {run_context.incident_report_file}')
        print(f'Summary JSON: {run_context.run_summary_file}')
        print(f'Processed incidents JSON: {run_context.processed_incidents_file}')
        print(f'Processed incidents CSV: {run_context.processed_incidents_csv_file}')
        print(f'Charts folder: {run_context.charts_dir}')
        print(f'Run log: {run_context.log_file}')
        print(f"Total incidents processed: {summary['total_incidents']}")

    return _build_pipeline_result(run_context, summary, packet_capture_result)


def _build_pipeline_result(run_context, summary: dict, packet_capture_result: dict) -> dict:
    return {
        'success': True,
        'error': None,
        'run_folder': str(run_context.run_dir),
        'run_folder_name': run_context.run_dir.name,
        'total_incidents': summary.get('total_incidents', 0),
        'packet_capture_enabled': config.PACKET_CAPTURE_ENABLED,
        'packet_capture_ran': packet_capture_result.get('enabled', False),
        'packet_capture_error': packet_capture_result.get('error'),
        'packet_capture_summary': packet_capture_result.get('summary', {}),
        'report_paths': {
            'incident_report': str(run_context.incident_report_file),
            'run_summary': str(run_context.run_summary_file),
            'processed_incidents': str(run_context.processed_incidents_file),
            'processed_incidents_csv': str(run_context.processed_incidents_csv_file),
            'charts_dir': str(run_context.charts_dir),
            'log_file': str(run_context.log_file),
        },
        'summary': summary,
    }


def _build_pipeline_error_result(error: Exception, show_console: bool = False) -> dict:
    error_message = f'{type(error).__name__}: {error}'
    try:
        error_logger = setup_logger(config.REPORTS_DIR / 'ir_pipeline_error.log')
        error_logger.exception('IR pipeline failed')
    except Exception:
        pass

    if show_console:
        print(f'IR pipeline failed: {error_message}')

    return {
        'success': False,
        'error': error_message,
        'run_folder': '',
        'run_folder_name': '',
        'total_incidents': 0,
        'packet_capture_enabled': config.PACKET_CAPTURE_ENABLED,
        'packet_capture_ran': False,
        'packet_capture_error': None,
        'packet_capture_summary': {},
        'report_paths': {},
        'summary': {},
    }


def main() -> None:
    run_ir_pipeline(show_console=True)


if __name__ == '__main__':
    main()
