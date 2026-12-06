"""Bising: find the scam in the family group chat.

Privacy: uploaded chats are read into memory, analysed and discarded. Nothing
is written to disk and message text is never logged.
"""
from pathlib import Path

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from detector import analyse_chat

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_FILE = BASE_DIR / "sample_data" / "family_chat_android.txt"
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

PLACEHOLDER_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Bising</title></head>
<body style="font-family:sans-serif;max-width:40rem;margin:3rem auto">
<h1>Bising</h1>
<p>Find the scam in the family group chat. (Frontend coming soon.)</p>
<form action="/analyse" method="post" enctype="multipart/form-data">
  <input type="file" name="chat" accept=".txt"> <button>Analyse</button>
</form>
<p><a href="/analyse/sample">Try the sample chat (JSON)</a></p>
</body></html>"""


def error(message: str, status: int):
    return jsonify({"error": message}), status


def decode_upload(raw: bytes) -> str:
    # WhatsApp exports are UTF-8, sometimes with a BOM.
    return raw.decode("utf-8-sig", errors="replace")


@app.get("/")
def index():
    if (BASE_DIR / "templates" / "index.html").exists():
        return render_template("index.html")
    return PLACEHOLDER_HTML


@app.post("/analyse")
def analyse():
    upload = request.files.get("chat")
    if upload is None or upload.filename == "":
        return error('No file uploaded. Send a WhatsApp export in the "chat" field.', 400)
    raw = upload.read()  # in memory only, never saved
    if not raw.strip():
        return error("The uploaded file is empty.", 400)
    return jsonify(analyse_chat(decode_upload(raw)))


@app.get("/analyse/sample")
def analyse_sample():
    if not SAMPLE_FILE.exists():
        return error(
            "Sample chat not found yet (sample_data/family_chat_android.txt). "
            "It is added on the extras branch.",
            404,
        )
    return jsonify(analyse_chat(SAMPLE_FILE.read_text(encoding="utf-8-sig")))


@app.errorhandler(RequestEntityTooLarge)
def too_large(_e):
    return error("File is too large. The maximum size is 2 MB.", 413)


if __name__ == "__main__":
    app.run(debug=True)
