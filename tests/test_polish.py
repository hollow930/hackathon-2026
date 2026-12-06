"""Page polish: link preview tags, tab icon, and the 'new number' explanation wording."""
from pathlib import Path

import app as app_module
from detector import analyse_chat

ROOT = Path(__file__).resolve().parent.parent
NEW_NUMBER = "+60 11-0000 7777"
EARLY = "".join(f"06/12/2026, 08:0{i} - Mum: Good morning {i}\n" for i in range(6))


def test_page_has_icon_and_link_preview():
    client = app_module.app.test_client()
    html = client.get("/").get_data(as_text=True)
    assert 'rel="icon"' in html and "/static/favicon.svg" in html
    assert 'property="og:title"' in html and 'property="og:image"' in html
    assert "static/og-image.png" in html
    assert (ROOT / "static" / "favicon.svg").exists()
    assert (ROOT / "static" / "og-image.png").exists()
    assert client.get("/static/favicon.svg").status_code == 200


def test_new_number_explanation_mentions_someone_elses_phone():
    out = analyse_chat(EARLY
        + f"06/12/2026, 09:10 - {NEW_NUMBER}: Hi Ma, it's Ben using my friend's phone\n"
        + f"06/12/2026, 09:14 - {NEW_NUMBER}: Can help pay my rent first? RM800, I pay you back Friday\n")
    ask = next(m for m in out["messages"] if "rent" in m["text"])
    linked = [r for r in ask["reasons"] if r["type"] == "linked_messages"]
    assert linked, ask["reasons"]
    expl = linked[0]["explanation"]
    assert "new number or someone else's phone" in expl
    assert "said they have a new number" not in expl
