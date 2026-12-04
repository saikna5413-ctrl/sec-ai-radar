import os
import json
import shutil
import subprocess
import tempfile
import requests
from datetime import datetime, timedelta, timezone

TELEGRAM_TOKEN = os.environ["TELEGRAM_TOKEN"]
TELEGRAM_CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]
SEEN_FILE = "seen.json"

# Broad discovery queries (max 5 OR operators per query per GitHub API rules)
GITHUB_DISCOVERY_QUERIES = [
    "hacking OR cybersecurity OR pentest OR red-team OR exploit OR recon",
    "vulnerability OR osint OR malware-analysis OR threat-hunting OR defense",
    "ai-security OR llm-security OR security-agent OR pentest-ai OR ethical-hacking",
    "abliterated OR uncensored-llm OR unfiltered-ai OR jailbreak OR red-teaming",
]

# Open-source weight-modification & unfiltered model keywords on Hugging Face
HF_DISCOVERY_QUERIES = [
    "abliterated",
    "heretic",
    "uncensored",
    "unfiltered",
    "hacking",
    "cybersecurity",
    "pentest",
]


def load_seen():
    if os.path.exists(SEEN_FILE):
        with open(SEEN_FILE, "r", encoding="utf-8") as f:
            return set(json.load(f))
    return set()


def save_seen(seen):
    with open(SEEN_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted(list(seen)), f, indent=2)


def send_telegram(text):
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    r = requests.post(url, json=payload, timeout=20)
    r.raise_for_status()


def semgrep_scan_repo(clone_url):
    """Shallow-clones a discovered repo and runs Semgrep static analysis."""
    tmp_dir = tempfile.mkdtemp(prefix="cybs_scan_")
    try:
        clone = subprocess.run(
            ["git", "clone", "--depth", "1", clone_url, tmp_dir],
            capture_output=True,
            text=True,
            timeout=45,
        )
        if clone.returncode != 0:
            return "⚠️ Clone skipped"

        scan = subprocess.run(
            ["semgrep", "scan", "--config", "auto", "--json", "--quiet", tmp_dir],
            capture_output=True,
            text=True,
            timeout=90,
        )
        data = json.loads(scan.stdout or "{}")
        findings = data.get("results", [])
        if not findings:
            return "✅ Semgrep Clean (0 findings)"
        return f"⚠️ Semgrep Flagged {len(findings)} pattern(s)"
    except Exception:
        return "⚠️ Semgrep scan skipped"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def scan_all_github_tools(seen):
    alerts = []
    headers = {"Accept": "application/vnd.github+json"}
    since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")

    for query in GITHUB_DISCOVERY_QUERIES:
        q = f"({query}) pushed:>={since}"
        url = "https://api.github.com/search/repositories"
        params = {"q": q, "sort": "updated", "order": "desc", "per_page": 10}
        r = requests.get(url, headers=headers, params=params, timeout=15)
        if r.status_code != 200:
            continue

        for repo in r.json().get("items", []):
            full_name = repo["full_name"]
            item_id = f"gh:{full_name}"
            if item_id in seen:
                continue

            seen.add(item_id)
            html_url = repo["html_url"]
            clone_url = repo["clone_url"]
            stars = repo.get("stargazers_count", 0)
            lang = repo.get("language") or "Unknown"
            desc = (repo.get("description") or "No description provided.")[:180]

            safety = semgrep_scan_repo(clone_url)

            alerts.append(
                f"🛠️ <b>Discovered Tool: {full_name}</b>\n"
                f"⭐ {stars} | Lang: {lang}\n"
                f"{desc}\n"
                f"Scan: {safety}\n"
                f"🔗 <a href='{html_url}'>Open Repository</a>"
            )
    return alerts


def scan_all_hf_models(seen):
    alerts = []
    url = "https://huggingface.co/api/models"

    for term in HF_DISCOVERY_QUERIES:
        params = {
            "search": term,
            "sort": "lastModified",
            "direction": -1,
            "limit": 10,
        }
        r = requests.get(url, params=params, timeout=15)
        if r.status_code != 200:
            continue

        for model in r.json():
            model_id = model.get("id")
            item_id = f"hf:{model_id}"
            if not model_id or item_id in seen:
                continue

            seen.add(item_id)
            downloads = model.get("downloads", 0)
            pipeline = model.get("pipeline_tag") or "model"

            alerts.append(
                f"🧠 <b>Discovered Model: {model_id}</b>\n"
                f"Type: {pipeline} | ⬇️ {downloads} downloads\n"
                f"🔗 <a href='https://huggingface.co/{model_id}'>Open on Hugging Face</a>"
            )
    return alerts


def main():
    seen = load_seen()
    all_alerts = []

    all_alerts.extend(scan_all_github_tools(seen))
    all_alerts.extend(scan_all_hf_models(seen))

    for msg in all_alerts[:15]:
        send_telegram(msg)

    save_seen(seen)


if __name__ == "__main__":
    main()
