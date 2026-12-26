import csv
import hashlib
import io
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv
import requests


load_dotenv()
AUTH_KEY = os.getenv("ABUSECH_AUTH_KEY", "").strip()
OUTPUT_FILE = Path("public/data/indicators.json")


def fetch_with_retry(url: str, timeout: int = 180, retries: int = 3) -> str:
    for attempt in range(1, retries + 1):
        try:
            with requests.get(url, stream=True, timeout=timeout) as resp:
                resp.raise_for_status()
                chunks = []
                for chunk in resp.iter_content(chunk_size=1024 * 1024):
                    if chunk:
                        chunks.append(chunk)
                return b"".join(chunks).decode("utf-8", errors="replace")
        except (
            requests.exceptions.ChunkedEncodingError,
            requests.exceptions.ConnectionError,
            requests.exceptions.Timeout,
        ) as e:
            print(f"Attempt {attempt}/{retries} failed for URLhaus: {e}")
            if attempt == retries:
                raise
            time.sleep(5 * attempt)


def defang(value: str, ioc_type: str) -> str:
    cleaned = value.strip()
    if ioc_type == "url":
        cleaned = re.sub(r"^https?://", lambda m: m.group(0).replace("http", "hxxp", 1), cleaned, flags=re.IGNORECASE)
    return cleaned.replace(".", "[.]")


def make_id(ioc_type: str, value: str) -> str:
    return hashlib.sha256(f"{ioc_type}:{value.strip().lower()}".encode("utf-8")).hexdigest()[:16]


def fetch_threatfox(auth_key: str) -> list[dict]:
    url = "https://threatfox-api.abuse.ch/api/v1/"
    headers = {"Auth-Key": auth_key}
    resp = requests.post(url, headers=headers, json={"query": "get_iocs", "days": 2}, timeout=25)
    resp.raise_for_status()
    payload = resp.json()
    if payload.get("query_status") != "ok":
        return []

    rows = []
    for item in payload.get("data", []):
        ioc_val = (item.get("ioc") or "").strip()
        ioc_type = (item.get("ioc_type") or "unknown").strip().lower()
        if not ioc_val:
            continue
        conf = int(item.get("confidence_level") or 50)
        severity = "critical" if conf >= 85 else "high" if conf >= 65 else "medium"
        tags = item.get("tags") if isinstance(item.get("tags"), list) else []
        rows.append({
            "id": make_id(ioc_type, ioc_val),
            "type": ioc_type,
            "value": ioc_val,
            "defanged": defang(ioc_val, ioc_type),
            "source": "ThreatFox",
            "malware": item.get("malware_printable") or "Unknown",
            "confidence": conf,
            "severity": severity,
            "tags": tags,
            "first_seen": item.get("first_seen") or "",
        })
    return rows


def fetch_urlhaus(auth_key: str, limit: int = 200) -> list[dict]:
    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
    text = fetch_with_retry(url, timeout=180, retries=3)

    # URLhaus CSV exports start with '#' comment lines; strip them before parsing
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    if not lines:
        return []

    fieldnames = ["id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter"]
    reader = csv.DictReader(io.StringIO("\n".join(lines)), fieldnames=fieldnames)

    rows = []
    for row in reader:
        mal_url = (row.get("url") or "").strip()
        if not mal_url:
            continue
        status = (row.get("url_status") or "").strip().lower()
        severity = "high" if status == "online" else "medium"
        raw_tags = (row.get("tags") or "").strip()
        tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
        rows.append({
            "id": make_id("url", mal_url),
            "type": "url",
            "value": mal_url,
            "defanged": defang(mal_url, "url"),
            "source": "URLhaus",
            "malware": (row.get("threat") or "malware_download").strip(),
            "confidence": 80 if status == "online" else 60,
            "severity": severity,
            "tags": tags,
            "first_seen": (row.get("dateadded") or "").strip(),
        })
        if len(rows) >= limit:
            break
    return rows


def main() -> None:
    if not AUTH_KEY:
        raise RuntimeError("ABUSECH_AUTH_KEY is missing in .env")

    combined = []
    combined.extend(fetch_threatfox(AUTH_KEY))
    combined.extend(fetch_urlhaus(AUTH_KEY))

    unique = {}
    for item in combined:
        unique[item["id"]] = item

    data = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "total": len(unique),
        "indicators": list(unique.values()),
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Saved {len(unique)} indicators to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
