import json
import os
import random
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone

import requests

TELEGRAM_TOKEN = os.environ["TELEGRAM_TOKEN"]
TELEGRAM_CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]

SEEN_FILE = "seen.json"
RECENT_FILE = "recent_alerts.json"

SPAM_WORDS = {
    "aimbot", "wallhack", "esp", "triggerbot", "roblox", "fortnite",
    "valorant", "cs2", "apex", "spoofer", "hwid", "injector",
    "executor", "synapse", "krnl", "cracked", "keygen", "free-nitro",
    "stealer", "grabber", "rat-builder", "crypter"
}

GH_QUERIES = [
    ("Red Team / Pentest", "pentest OR exploit OR red-team OR c2"),
    ("Recon & OSINT", "recon OR osint OR subdomain OR vulnerability-scanner"),
    ("Blue Team / Detection", "sigma OR yara OR blue-team OR incident-response OR threat-hunting"),
    ("AI Security", "llm-security OR prompt-injection OR ai-security OR red-teaming-llm"),
]

HF_TAGS = ["cybersecurity", "security", "code", "pentest"]


def load_json(path, default):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return default
    return default


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _retry_delay(resp, attempt, base=2.0):
    if resp is not None:
        ra = resp.headers.get("Retry-After")
        if ra:
            try:
                return max(float(ra), 0.5) + random.uniform(0.1, 0.5)
            except ValueError:
                pass
    return min((base * (2 ** attempt)) + random.uniform(0.1, 0.8), 30.0)


def req_with_retry(method, url, max_retries=4, **kwargs):
    kwargs.setdefault("timeout", 20)
    for attempt in range(max_retries + 1):
        try:
            r = requests.request(method, url, **kwargs)
            if r.status_code == 429 or r.status_code >= 500:
                if attempt == max_retries:
                    return r
                time.sleep(_retry_delay(r, attempt))
                continue
            return r
        except requests.RequestException:
            if attempt == max_retries:
                raise
            time.sleep(min((2.0 * (2 ** attempt)) + random.uniform(0.1, 0.8), 30.0))
    return None


def is_clean(text):
    lower = (text or "").lower()
    return not any(w in lower for w in SPAM_WORDS)


def run_semgrep_scan(clone_url):
    tmpdir = tempfile.mkdtemp(prefix="radar_scan_")
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", clone_url, tmpdir],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=45,
        )
        res = subprocess.run(
            ["semgrep", "--config", "auto", "--json", "--quiet", tmpdir],
            capture_output=True,
            text=True,
            timeout=90,
        )
        data = json.loads(res.stdout or "{}")
        results = data.get("results", [])
        if not results:
            return "✅ Semgrep: 0 issues flagged"
        high = sum(1 for x in results if x.get("extra", {}).get("severity") == "ERROR")
        warn = sum(1 for x in results if x.get("extra", {}).get("severity") == "WARNING")
        return f"⚠️ Semgrep: {len(results)} findings (High: {high}, Warn: {warn})"
    except Exception:
        return "ℹ️ Semgrep: scan skipped/timed out"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def send_telegram_card(text, item_key):
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
        "reply_markup": {
            "inline_keyboard": [[
                {"text": "⭐ Save", "callback_data": f"save|{item_key[:55]}"},
                {"text": "🧠 Explain", "callback_data": f"explain|{item_key[:55]}"},
                {"text": "🔎 Similar", "callback_data": f"similar|{item_key[:55]}"},
            ]]
        },
    }
    req_with_retry("POST", url, json=payload)


def discover_github(seen, recent):
    since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")
    headers = {"Accept": "application/vnd.github+json"}
    sent = 0

    for category, q in GH_QUERIES:
        if sent >= 4:
            break
        r = req_with_retry(
            "GET",
            "https://api.github.com/search/repositories",
            headers=headers,
            params={
                "q": f"({q}) pushed:>={since} stars:>=10 fork:false",
                "sort": "updated",
                "order": "desc",
                "per_page": 6,
            },
        )
        if r is None or r.status_code != 200:
            continue

        for repo in r.json().get("items", []):
            if sent >= 4:
                break
            key = f"gh:{repo['full_name']}"
            if key in seen:
                continue
            blob = f"{repo['full_name']} {repo.get('description') or ''} {' '.join(repo.get('topics') or [])}"
            if not is_clean(blob):
                continue

            semgrep_note = run_semgrep_scan(repo["clone_url"])
            desc = (repo.get("description") or "No description.")[:180]
            msg = (
                f"🛡️ <b>[{category}]</b>\n"
                f"<b>{repo['full_name']}</b> (⭐ {repo['stargazers_count']})\n"
                f"{desc}\n"
                f"{semgrep_note}\n"
                f"🔗 {repo['html_url']}"
            )
            send_telegram_card(msg, key)
            seen.append(key)
            recent.append({"key": key, "category": category, "url": repo["html_url"]})
            sent += 1
            time.sleep(1.2)


def discover_huggingface(seen, recent):
    sent = 0
    for tag in HF_TAGS:
        if sent >= 2:
            break
        r = req_with_retry(
            "GET",
            "https://huggingface.co/api/models",
            params={"search": tag, "sort": "lastModified", "direction": -1, "limit": 6},
        )
        if r is None or r.status_code != 200:
            continue

        for m in r.json():
            if sent >= 2:
                break
            mid = m.get("id", "")
            key = f"hf:{mid}"
            if not mid or key in seen or m.get("downloads", 0) < 20:
                continue
            if not is_clean(mid):
                continue

            url = f"https://huggingface.co/{mid}"
            msg = (
                f"🧠 <b>[AI / Model Radar]</b>\n"
                f"<b>{mid}</b> (⬇️ {m.get('downloads', 0)})\n"
                f"Tag match: <code>{tag}</code>\n"
                f"🔗 {url}"
            )
            send_telegram_card(msg, key)
            seen.append(key)
            recent.append({"key": key, "category": "AI Model", "url": url})
            sent += 1
            time.sleep(1.2)


def main():
    seen = load_json(SEEN_FILE, [])
    recent = load_json(RECENT_FILE, [])

    discover_github(seen, recent)
    discover_huggingface(seen, recent)

    save_json(SEEN_FILE, seen[-2000:])
    save_json(RECENT_FILE, recent[-100:])


if __name__ == "__main__":
    main()
