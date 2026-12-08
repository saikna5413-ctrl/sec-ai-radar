import os
import json
import requests
from telegram import Update
from telegram.ext import (
    Application,
    CommandHandler,
    MessageHandler,
    CallbackQueryHandler,
    ContextTypes,
    filters,
)

TELEGRAM_TOKEN = os.environ["TELEGRAM_TOKEN"]
ALLOWED_CHAT_ID = int(os.environ["TELEGRAM_CHAT_ID"])
GEMINI_API_KEY = os.environ["GEMINI_API_KEY"]

FAV_FILE = "favorites.json"
RECENT_FILE = "recent_alerts.json"
CHAT_HISTORY = []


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


def ask_gemini(user_prompt, extra_context=""):
    url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent"
    headers = {"Content-Type": "application/json", "x-goog-api-key": GEMINI_API_KEY}
    system_instruction = (
        "You are Cyb$.AI, a fast, technical cybersecurity and AI research assistant. "
        "Provide: (1) practical tool/model recommendations, (2) attack-to-defense pairings showing both lab usage and defender detection, "
        "(3) isolated VM/lab setup notes and hardware fit checks (CPU/GPU/GGUF), and (4) plain-English Semgrep finding explanations."
    )
    history_block = "\n".join(CHAT_HISTORY[-6:])
    full_text = f"Recent chat:\n{history_block}\n\nContext:\n{extra_context}\n\nRequest:\n{user_prompt}"

    body = {
        "system_instruction": {"parts": [{"text": system_instruction}]},
        "contents": [{"role": "user", "parts": [{"text": full_text}]}],
    }
    try:
        r = requests.post(url, headers=headers, json=body, timeout=25)
        reply = r.json()["candidates"][0]["content"]["parts"][0]["text"]
        CHAT_HISTORY.append(f"User: {user_prompt}")
        CHAT_HISTORY.append(f"AI: {reply[:500]}")
        return reply
    except Exception as e:
        return f"⚠️ AI Error: {e}"


def live_search(topic):
    headers = {"Accept": "application/vnd.github+json"}
    lines = [f"🔎 <b>Live Results for:</b> <code>{topic}</code>\n"]

    gh = requests.get(
        "https://api.github.com/search/repositories",
        headers=headers,
        params={"q": f"{topic} stars:>=5", "sort": "stars", "order": "desc", "per_page": 5},
        timeout=12,
    )
    if gh.status_code == 200:
        lines.append("<b>🛠️ Top GitHub Tools:</b>")
        for r in gh.json().get("items", []):
            desc = (r.get("description") or "")[:100]
            lines.append(f"• <a href='{r['html_url']}'>{r['full_name']}</a> (⭐ {r['stargazers_count']}) — {desc}")

    hf = requests.get(
        "https://huggingface.co/api/models",
        params={"search": topic, "sort": "downloads", "direction": -1, "limit": 4},
        timeout=12,
    )
    if hf.status_code == 200:
        lines.append("\n<b>🧠 Top Hugging Face Models:</b>")
        for m in hf.json():
            lines.append(f"• <a href='https://huggingface.co/{m['id']}'>{m['id']}</a> (⬇️ {m.get('downloads', 0)})")

    return "\n".join(lines)


async def send_long(update_or_msg, text, html=False):
    for chunk in [text[i:i + 3900] for i in range(0, len(text), 3900)]:
        await update_or_msg.reply_text(
            chunk,
            parse_mode="HTML" if html else None,
            disable_web_page_preview=True,
        )


async def cmd_find(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_chat.id != ALLOWED_CHAT_ID:
        return
    topic = " ".join(context.args).strip()
    if not topic:
        await update.message.reply_text("Usage: /find <topic> (example: /find web pentest)")
        return
    results = live_search(topic)
    await send_long(update.message, results, html=True)
    ai_notes = ask_gemini(f"Give a quick comparison, attack-to-defense note, and safe lab tip for:\n{results}")
    await send_long(update.message, ai_notes)


async def cmd_compare(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_chat.id != ALLOWED_CHAT_ID:
        return
    items = " ".join(context.args).strip()
    if not items:
        await update.message.reply_text("Usage: /compare <tool1 vs tool2>")
        return
    reply = ask_gemini(f"Compare side-by-side (workflow, requirements, strengths, limitations): {items}")
    await send_long(update.message, reply)


async def cmd_saved(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_chat.id != ALLOWED_CHAT_ID:
        return
    favs = load_json(FAV_FILE, [])
    if not favs:
        await update.message.reply_text("📭 No saved bookmarks yet. Tap ⭐ Save on any alert card!")
        return
    text = "⭐ <b>Saved Bookmarks:</b>\n\n" + "\n".join(f"• <code>{f}</code>" for f in favs[-15:])
    await send_long(update.message, text, html=True)


async def handle_buttons(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    if query.message.chat.id != ALLOWED_CHAT_ID:
        return
    await query.answer()
    action, item_key = query.data.split("|", 1)

    if action == "save":
        favs = load_json(FAV_FILE, [])
        if item_key not in favs:
            favs.append(item_key)
            save_json(FAV_FILE, favs)
        await query.message.reply_text(f"⭐ Saved {item_key} to your bookmarks!")

    elif action == "explain":
        reply = ask_gemini(
            f"Explain {item_key}: what it does, attack-to-defense pairing, hardware/VM requirements, and how to test safely in a lab."
        )
        await send_long(query.message, reply)

    elif action == "similar":
        topic = item_key.split("/")[-1].replace("-", " ")
        results = live_search(topic)
        await send_long(query.message, results, html=True)


async def handle_chat(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_chat.id != ALLOWED_CHAT_ID:
        return
    user_text = update.message.text.strip()
    recent = load_json(RECENT_FILE, [])
    recent_ctx = "\n".join(r["key"] for r in recent[-10:])

    # If user asks for tools/models naturally, run live search first
    triggers = ["find", "tool", "tools", "model", "models", "pentest", "recon", "scanner", "give me"]
    extra = live_search(user_text) if any(w in user_text.lower() for w in triggers) else ""
    if extra:
        await send_long(update.message, extra, html=True)

    reply = ask_gemini(user_text, extra_context=f"Recent radar items: {recent_ctx}\n{extra}")
    await send_long(update.message, reply)


def main():
    app = Application.builder().token(TELEGRAM_TOKEN).build()
    app.add_handler(CommandHandler("find", cmd_find))
    app.add_handler(CommandHandler("compare", cmd_compare))
    app.add_handler(CommandHandler("saved", cmd_saved))
    app.add_handler(CallbackQueryHandler(handle_buttons))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_chat))
    app.run_polling()


if __name__ == "__main__":
    main()
