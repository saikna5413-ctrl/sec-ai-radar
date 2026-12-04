from datetime import datetime, timedelta, timezone
import json
import os
import subprocess
import tempfile
import urllib.request
import xml.etree.ElementTree as ET

BOT_TOKEN = os.environ["TELEGRAM_TOKEN"]
CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]
STATE_FILE = "seen.json"
HEADERS = {"User-Agent": "SecAIRadar/2.0"}
ATOM_NS = {"atom": "http://www.w3.org/2005/Atom"}

CORE_TOOLS = [
    "projectdiscovery/nuclei-templates",
    "SpecterOps/BloodHound",
    "SigmaHQ/sigma",
    "NVIDIA/garak",
    "ggml-org/llama.cpp",
]


def load_seen():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return set(json.load(f))
    return set()


def save_seen(seen):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted(list(seen))[-1000:], f, indent=2)


def fetch_json(url):
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def scan_repo_with_semgrep(clone_url):
    """Clones a new repo into a temporary folder and runs Semgrep static scan."""
    with tempfile.TemporaryDirectory() as tmpdir:
        repo_dir = os.path.join(tmpdir, "repo")
        clone = subprocess.run(
            ["git", "clone", "--depth", "1", clone_url, repo_dir],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if clone.returncode != 0:
            return "Scan skipped (clone failed)"

        res = subprocess.run(
            ["semgrep", "scan", "--config", "auto", "--json", "--quiet", repo_dir],
            capture_output=True,
            text=True,
            timeout=90,
        )
        try:
            findings = json.loads(res.stdout).get("results", [])
            high = sum(
                1
                for f in findings
                if f.get("extra", {}).get("severity") == "ERROR"
            )
            warn = sum(
                1
                for f in findings
                if f.get("extra", {}).get("severity") == "WARNING"
            )
            if high > 0:
                return f"HIGH RISK ({high} critical flags, {warn} warnings)"
            if warn > 0:
                return f"CAUTION ({warn} warnings - inspect code first)"
            return "CLEAN (0 static security flags)"
        except Exception:
            return "Scan inconclusive"


def check_active_attacks():
    data = fetch_json("https://cve.now/feed?filter=kev&format=json")
    alerts = []
    for item in data.get("items", [])[:6]:
        uid = f"kev:{item['id']}"
        alerts.append((
            uid,
            f"ACTIVE CYBERATTACK (CISA KEV)\n"
            f"- {item.get('title', 'Unknown CVE')}\n"
            f"- {item.get('summary', '')[:220]}\n"
            f"- {item.get('url', '')}",
        ))
    return alerts


def check_existing_tools():
    alerts = []
    for repo in CORE_TOOLS:
        url = f"https://github.com/{repo}/releases.atom"
        try:
            req = urllib.request.Request(url, headers=HEADERS)
            with urllib.request.urlopen(req, timeout=15) as resp:
                root = ET.fromstring(resp.read())
            entry = root.find("atom:entry", ATOM_NS)
            if entry is not None:
                rel_id = entry.find("atom:id", ATOM_NS).text
                title = entry.find("atom:title", ATOM_NS).text
                link = entry.find("atom:link", ATOM_NS).attrib.get("href", "")
                alerts.append((
                    f"rel:{rel_id}",
                    f"TOOL UPDATE: {repo}\n- Version: {title}\n- {link}",
                ))
        except Exception:
            continue
    return alerts


def check_new_github_repos(topic, label, run_scan=False):
    since = (datetime.now(timezone.utc) - timedelta(days=5)).strftime(
        "%Y-%m-%d"
    )
    url = (
        "https://api.github.com/search/repositories"
        f"?q=topic:{topic}+created:>{since}+stars:>=8"
        "&sort=stars&order=desc&per_page=5"
    )
    data = fetch_json(url)
    alerts = []
    for repo in data.get("items", []):
        uid = f"gh:{repo['full_name']}"
        scan_line = ""
        if run_scan:
            verdict = scan_repo_with_semgrep(repo["clone_url"])
            scan_line = f"\n- Security Scan: {verdict}"

        alerts.append((
            uid,
            f"{label}: {repo['full_name']} (Stars: {repo['stargazers_count']})\n"
            f"- {(repo.get('description') or 'No description')[:180]}"
            f"{scan_line}\n"
            f"- {repo['html_url']}",
        ))
    return alerts


def check_new_ai_models():
    models = fetch_json(
        "https://huggingface.co/api/models?sort=trendingScore&direction=-1&limit=5"
    )
    alerts = []
    for m in models:
        mid = m.get("id", "")
        alerts.append((
            f"hf:{mid}",
            f"TRENDING AI MODEL: {mid}\n"
            f"- Task: {m.get('pipeline_tag') or 'general'} | Likes: {m.get('likes', 0)}\n"
            f"- https://huggingface.co/{mid}",
        ))
    return alerts


def send_telegram(text):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    payload = json.dumps({
        "chat_id": int(CHAT_ID),
        "text": text,
        "disable_web_page_preview": True,
    }).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}
    )
    urllib.request.urlopen(req, timeout=15)


def main():
    seen = load_seen()
    candidates = []
    raw_items = (
        check_active_attacks()
        + check_existing_tools()
        + check_new_ai_models()
    )
    for uid, msg in raw_items:
        if uid not in seen:
            candidates.append((uid, msg))

    for uid, msg in check_new_github_repos(
        "cybersecurity", "NEW SEC TOOL", run_scan=True
    ):
        if uid not in seen:
            candidates.append((uid, msg))

    for uid, msg in check_new_github_repos(
        "ai-security", "NEW AI SEC TOOL", run_scan=True
    ):
        if uid not in seen:
            candidates.append((uid, msg))

    for uid, msg in candidates[:15]:
        send_telegram(msg)
        seen.add(uid)

    save_seen(seen)


if __name__ == "__main__":
    main()
