NVIDIA_API_KEY = os.environ["NVIDIA_API_KEY"]
NVIDIA_MODEL = os.environ.get("NVIDIA_MODEL", "meta/llama-3.3-70b-instruct")


def ask_ai(user_prompt, extra_context=""):
    url = "https://integrate.api.nvidia.com/v1/chat/completions"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {NVIDIA_API_KEY}",
    }
    system_instruction = (
        "You are Cyb$.AI, a fast, technical cybersecurity and AI research assistant. "
        "Provide: (1) practical tool/model recommendations, (2) attack-to-defense pairings showing both lab usage and defender detection, "
        "(3) isolated VM/lab setup notes and hardware fit checks (CPU/GPU/GGUF), and (4) plain-English Semgrep finding explanations."
    )
    history_block = "\n".join(CHAT_HISTORY[-6:])
    full_text = f"Recent chat:\n{history_block}\n\nContext:\n{extra_context}\n\nRequest:\n{user_prompt}"

    body = {
        "model": NVIDIA_MODEL,
        "messages": [
            {"role": "system", "content": system_instruction},
            {"role": "user", "content": full_text},
        ],
        "temperature": 0.4,
        "max_tokens": 1200,
    }
    try:
        r = post_with_429_retry(url, headers=headers, json_payload=body, max_retries=4, timeout=30)
        if r is None:
            return "⚠️ No response from NVIDIA API."
        if r.status_code == 429:
            return "⏳ NVIDIA rate limit reached after retries. Wait a minute and try again."
        r.raise_for_status()
        reply = r.json()["choices"][0]["message"]["content"]
        CHAT_HISTORY.append(f"User: {user_prompt}")
        CHAT_HISTORY.append(f"AI: {reply[:500]}")
        return reply
    except Exception as e:
        return f"⚠️ AI Error: {e}"
