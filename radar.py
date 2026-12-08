import os
import json
import shutil
import subprocess
import tempfile
import requests
from datetime import datetime, timedelta, timezone

TELEGRAM_TOKEN = os.environ["TELEGRAM_TOKEN"]
TELEGRAM_CHAT_ID = str(os.environ["TELEGRAM_CHAT_ID"])

SEEN_FILE = "seen.json"
RECENT_FILE = "recent_alerts.json"

GITHUB_DISCOVERY_QUERIES = [
    "topic:offensive-security OR topic:red-teaming OR topic:pentesting OR topic:adversary-emulation",
    "topic:blue-teaming OR topic:threat-hunting OR topic:malware-analysis OR topic:reverse-engineering",
    "topic:ai-security OR topic:llm-security OR security-agent OR pentest-ai",
    "abliterated OR uncensored-llm OR unfiltered-ai OR jailbreak",
]

HF_DISCOVERY_QUERIES = [
    "abliterated",
    "heretic",
    "uncensored",
    "cybersecurity",
    "pentest",
]

SPAM_KEYWORDS = [
    "aimbot", "wallhack", "no recoil", "esp", "pubg", "valorant", "fortnite",
    "free fire", "robux", "keygen", "activator", "crack", "serial key",
    "carbon black", "crowdstrike", "sentinelone", "mod apk", "cheat",
]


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


def classify_category(text):
    t = text.lower()
    if any(k in t for k in ["blue-team", "defense", "detection", "hunting", "siem", "forensic"]):
        return "🛡️ Blue Team / Defense"
    if any(k in t for k in ["agent", "autonomous", "swarm", "llm-security", "ai-security"]):
        return "🤖 AI Security Agent"
    if any(k in t for k in ["abliterated", "heretic", "uncensored", "gguf", "weights"]):
        return "🧠 Model / Weights"
    return "⚔️ Red Team / Pentest"


def is_likely_spam(repo):
    name = (repo.get("full_name") or "").lower()
    desc = (repo.get("description") or "").lower()
    lang = repo.get("language")
    size_kb = repo.get("size", 0)
    if not lang or size_kb < 25:
        return True
    combined = f"{name} {desc}"
    return any(bad in combined for bad in SPAM_KEYWORDS)


def semgrep_scan_repo(clone_url):
    tmp_dir = tempfile.mkdtemp(prefix="cybs_scan_")
    try:
        clone = subprocess.run(
            ["git", "clone", "--depth", "1", clone_url, tmp_dir],
            capture_output=True, text=True, timeout=45,
        )
        if clone.returncode != 0:
            return "⚠️ Clone skipped"

        scan = subprocess.run(
            ["semgrep", "scan", "--config", "auto", "--json", "--quiet", tmp_dir],
            capture_output=True, text=True, timeout=90,
        )
        data = json.loads(scan.stdout or "{}")
        findings = data.get("results", [])
        if not findings:
            return "✅ Semgrep Clean (0 findings)"
        rules = sorted({f.get("check_id", "").split(".")[-1] for f in findings[:3]})
        return f"⚠️ Flagged {len(findings)} ({', '.join(rules)})"
    except Exception:
        return "⚠️ Semgrep skipped"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def send_alert_card(text, item_key):
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    reply_markup = {
        "inline_keyboard": [[
            {"text": "⭐ Save", "callback_data": f"save|{item_key}"},
            {"text": "🤖 Explain", "callback_data": f"explain|{item_key}"},
            {"text": "🔍 Similar", "callback_data": f"similar|{item_key}"},
        ]]
    }
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
        "reply_markup": reply_markup,
    }
    r = requests.post(url, json=payload, timeout=20)
    if r.status_code != 200:
        payload.pop("parse_mode", None)
        requests.post(url, json=payload, timeout=20)


def scan_github(seen):
    results = []
    headers = {"Accept": "application/vnd.github+json"}
    since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")

    for query in GITHUB_DISCOVERY_QUERIES:
        q = f"({query}) pushed:>={since} stars:>=10 forks:>=2 archived:false"
        r = requests.get(
            "https://api.github.com/search/repositories",
            headers=headers,
            params={"q": q, "sort": "updated", "order": "desc", "per_page": 6},
            timeout=15,
        )
        if r.status_code != 200:
            continue

        for repo in r.json().get("items", []):
            full_name = repo["full_name"]
            item_key = f"gh:{full_name}"
            if item_key in seen:
                continue
            if is_likely_spam(repo):
                seen.add(item_key)
                continue

            seen.add(item_key)
            desc = (repo.get("description") or "No description.")[:160]
            cat = classify_category(f"{full_name} {desc}")
            safety = semgrep_scan_repo(repo["clone_url"])
            has_license = "📜" if repo.get("license") else "⚠️ No License"

            msg = (
                f"{cat}\n"
                f"🛠️ <b>{full_name}</b>\n"
                f"⭐ {repo['stargazers_count']} | 🍴 {repo['forks_count']} | {repo.get('language')} | {has_license}\n"
                f"{desc}\n"
                f"Scan: {safety}\n"
                f"🔗 <a href='{repo['html_url']}'>Open Repository</a>"
            )
            results.append((item_key, msg))
    return results


def scan_huggingface(seen):
    results = []
    for term in HF_DISCOVERY_QUERIES:
        r = requests.get(
            "https://huggingface.co/api/models",
            params={"search": term, "sort": "lastModified", "direction": -1, "limit": 6},
            timeout=15,
        )
        if r.status_code != 200:
            continue

        for model in r.json():
            model_id = model.get("id")
            item_key = f"hf:{model_id}"
            if not model_id or item_key in seen:
                continue

            seen.add(item_key)
            tags = " ".join(model.get("tags", [])[:6])
            cat = classify_category(f"{model_id} {tags}")
            msg = (
                f"{cat}\n"
                f"🧠 <b>{model_id}</b>\n"
                f"Task: {model.get('pipeline_tag') or 'text-generation'} | ⬇️ {model.get('downloads', 0)} | ❤️ {model.get('likes', 0)}\n"
                f"🔗 <a href='https://huggingface.co/{model_id}'>Open on Hugging Face</a>"
            )
            results.append((item_key, msg))
    return results


def main():
    seen = set(load_json(SEEN_FILE, []))
    recent = load_json(RECENT_FILE, [])

    discoveries = scan_github(seen)[:4] + scan_huggingface(seen)[:4]
    for item_key, msg in discoveries:
        send_alert_card(msg, item_key)
        recent.append({"key": item_key, "text": msg})

    save_json(SEEN_FILE, sorted(list(seen)))
    save_json(RECENT_FILE, recent[-30:])


if __name__ == "__main__":
    main()
