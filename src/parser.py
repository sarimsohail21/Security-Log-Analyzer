import csv, json
from pathlib import Path

FIELDS = {"timestamp", "source", "event_type", "username", "source_ip", "message"}


def read_csv_logs(path):
    path = Path(path)
    accepted, rejected = [], []

    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)


        missing = FIELDS - set(reader.fieldnames or [])

        if missing:
            raise ValueError(f"Missing CSV columns: {sorted(missing)}")

        for number, row in enumerate(reader, start=2):
            if not row or all(not str(v or "").strip() for v in row.values()):
                rejected.append({"row": number, "reason": "Blank row"})
            else:
                accepted.append(row)

    return accepted, rejected


def read_json_logs(path):
    with Path(path).open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("JSON must contain a list of event objects")
    good, bad = [], []
    for number, item in enumerate(data, start=1):
        if isinstance(item, dict): good.append(item)
        else: bad.append({"row": number, "reason": "Not an object"})
    return good, bad

def read_logs(path):
    suffix = Path(path).suffix.lower()
    if suffix == ".csv": return read_csv_logs(path)
    if suffix == ".json": return read_json_logs(path)
    raise ValueError("Only .csv and .json are supported")