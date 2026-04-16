import json
from pathlib import Path

from app.config import PLAYBOOKS_DIR


class PlaybookManager:
    def __init__(self, playbooks_dir: Path = PLAYBOOKS_DIR) -> None:
        self.playbooks_dir = playbooks_dir

    def get_playbook(self, incident_type: str) -> dict:
        playbook_path = self.playbooks_dir / f'{incident_type}.json'
        if not playbook_path.exists():
            raise FileNotFoundError(f'Playbook not found for type: {incident_type}')

        with playbook_path.open('r', encoding='utf-8') as file:
            return json.load(file)
