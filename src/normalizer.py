from datetime import datetime

FIELDS = ("timestamp", "source", "event_type", "username", "source_ip", "message")

def normalize_events(rows):
    good, bad = [], []
    for number, row in enumerate(rows, start=1):
        try:
            missing = [key for key in FIELDS if key not in row]
            if missing: raise ValueError(f"Missing fields: {missing}")
            stamp = str(row["timestamp"]).strip()
            parsed = None
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
                try:
                    parsed = datetime.strptime(stamp, fmt)
                    break
                except ValueError:
                    pass
            if parsed is None: raise ValueError("Invalid timestamp")
            good.append({
                "timestamp": parsed.isoformat(),
                "source": str(row["source"]).strip(),
                "event_type": str(row["event_type"]).strip().lower(),
                "username": str(row["username"] or "").strip(),
                "source_ip": str(row["source_ip"] or "").strip(),
                "message": str(row["message"] or "").strip()
            })
        except (ValueError, TypeError) as error:
            bad.append({"row": number, "reason": str(error)})
    return good, bad
