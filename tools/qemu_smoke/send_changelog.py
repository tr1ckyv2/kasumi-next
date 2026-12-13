#!/usr/bin/env python3
"""Send plain text for QEMU smoke runs only."""
import json
import os
from pathlib import Path
import re
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def chunks(text, limit=3600):
    buf = []
    size = 0
    for char in text:
        units = 1 if ord(char) <= 0xffff else 2
        if size + units > limit:
            yield "".join(buf)
            buf = []
            size = 0
        buf.append(char)
        size += units
    if buf:
        yield "".join(buf)


def main():
    if (os.environ.get("GITHUB_REPOSITORY", "").lower() != "tr1ckyv2/kasumi-next"
            or os.environ.get("GITHUB_REF") != "refs/heads/test/arm64-qemu-smoke"):
        raise SystemExit("Only the Kasumi Next QEMU test branch may send this text.")
    bot = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat = os.environ.get("TELEGRAM_CHAT_ID", "")
    thread = os.environ.get("KPM_MESSAGE_THREAD_ID", "")
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", bot) or not chat.strip():
        raise SystemExit("Check the Telegram bot and chat secrets.")
    if thread and not re.fullmatch(r"[1-9][0-9]*", thread):
        raise SystemExit("Check the Telegram topic secret.")
    report = Path("qemu-changelog.txt").read_text(encoding="utf-8")
    if not report.startswith("ARM64 QEMU test build #"):
        raise SystemExit("Expected the QEMU test changelog.")
    link = ("https://github.com/tr1ckyv2/kasumi-next/actions/runs/"
            + os.environ["GITHUB_RUN_ID"])
    for part in chunks(report + "\n" + link):
        payload = {"chat_id": chat, "text": part, "disable_web_page_preview": True}
        if thread:
            payload["message_thread_id"] = int(thread)
        req = Request("https://api.telegram.org/bot" + bot + "/sendMessage",
                      data=json.dumps(payload).encode(), method="POST",
                      headers={"Content-Type": "application/json"})
        try:
            with urlopen(req, timeout=25) as res:
                ok = json.load(res).get("ok") is True
        except HTTPError as exc:
            raise SystemExit(f"Telegram rejected the text (HTTP {exc.code}).") from None
        except (URLError, TimeoutError, ValueError):
            raise SystemExit("Telegram text delivery could not be confirmed.") from None
        if not ok:
            raise SystemExit("Telegram did not confirm text delivery.")
    print("Telegram confirmed the QEMU test changelog.")


if __name__ == "__main__":
    main()
