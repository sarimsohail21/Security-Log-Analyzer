import json
from pathlib import Path

def save_alerts(alerts, path="outputs/alerts.json"):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=4)

def load_alerts(path="outputs/alerts.json"):
    target = Path(path)
    if not target.exists(): return []
    with target.open("r", encoding="utf-8") as f:
        return json.load(f)