"""A small local model: "does this message read like a scam?"

The rules only catch phrases they were written for. This model learns how scam
messages read in general from our labelled examples, so it can notice a scam in
new wording. It is plain Python (no extra libraries), trains in about a second
when first used, and never sends anything anywhere.

How it works, in short: every message is broken into small pieces (words, pairs
of words, and 3-letter chunks, so "dibekukan", "bekukan" and "beku" share
pieces; Chinese is split into pairs of characters). A logistic regression learns
a weight for each piece from the labelled messages. A message's probability is
how strongly its pieces lean towards "scam".

Training data: sample_data/labelled_messages.json, sample_data/labelled_fresh.json,
and everyday family chat from the sample chats as "safe" examples (only messages
the rules find nothing in, so no scam line is ever learned as safe). Any file with "holdout"
in its name is never trained on: it is kept for honest testing.

The model only ever adds a modest amount to a message's score (see rules.py):
it can lift a message to yellow ("possible scam"), never to red on its own, and
the plain-English reasons still come from the rules.
"""
import json
import math
import random
import re
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "sample_data"
LABELLED_FILES = ("labelled_messages.json", "labelled_fresh.json")
SAFE_CHAT_FILES = ("clean_chat.txt", "family_chat_android.txt", "family_chat_ios.txt")

EPOCHS = 25
LEARNING_RATE = 0.2
L2 = 1e-4
SEED = 7

_CJK = re.compile(r"[一-鿿]")
_TOKEN = re.compile(r"[一-鿿]+|[^\W\d_]+|\d+")
_URL_PUNCT = re.compile(r"(?<=\w)[./:\-_](?=\w)")


def features(text: str) -> set[str]:
    from .rules import clean_text

    t = clean_text(text or "").lower()
    t = _URL_PUNCT.sub(" ", t)          # poslaju-my.top/pay -> poslaju my top pay
    feats, words = set(), []
    for tok in _TOKEN.findall(t):
        if tok.isdigit():
            word = "<num>" if len(tok) < 6 else "<longnum>"
            feats.add("w:" + word)
            words.append(word)
        elif _CJK.match(tok):
            for i in range(max(1, len(tok) - 1)):
                feats.add("z:" + tok[i:i + 2])
            words.append(tok)
        else:
            feats.add("w:" + tok)
            words.append(tok)
            padded = f" {tok} "
            for i in range(len(padded) - 2):
                feats.add("c:" + padded[i:i + 3])
    for a, b in zip(words, words[1:]):
        feats.add(f"b:{a} {b}")
    if re.search(r"(?:rm|\$)\s?\d", t):
        feats.add("has:amount")
    return feats


def _everyday_messages(path: Path) -> list[str]:
    """Chat messages the rules find nothing suspicious in (scored without the model)."""
    from .parser import parse_chat
    from .rules import score_message

    msgs = parse_chat(path.read_text(encoding="utf-8-sig"))
    return [m["text"] for m in msgs
            if not m.get("media_omitted") and m["text"].strip()
            and score_message(m, use_model=False)["score"] == 0]


def training_examples(exclude: tuple[str, ...] = ()) -> list[tuple[str, int]]:
    """(text, 1 for scam / 0 for safe) from the training files, minus any excluded file names."""
    examples = []
    for name in LABELLED_FILES:
        if name in exclude or "holdout" in name:
            continue
        path = DATA_DIR / name
        if not path.exists():
            continue
        for item in json.loads(path.read_text(encoding="utf-8")):
            if item.get("label") in ("scam", "safe") and isinstance(item.get("text"), str):
                examples.append((item["text"], 1 if item["label"] == "scam" else 0))
    for name in SAFE_CHAT_FILES:
        path = DATA_DIR / name
        if name not in exclude and path.exists():
            examples.extend((text, 0) for text in _everyday_messages(path))
    return examples


class Model:
    def __init__(self, examples: list[tuple[str, int]]):
        self.weights: dict[str, float] = {}
        self.bias = 0.0
        if not examples:
            return
        data = [(features(t), y) for t, y in examples]
        n_scam = sum(y for _, y in data) or 1
        n_safe = (len(data) - n_scam) or 1
        # balance the classes: the safe side has more examples
        class_weight = {1: len(data) / (2 * n_scam), 0: len(data) / (2 * n_safe)}
        rng = random.Random(SEED)
        order = list(range(len(data)))
        w = self.weights
        for _ in range(EPOCHS):
            rng.shuffle(order)
            for i in order:
                feats, y = data[i]
                p = self._sigmoid(self.bias + sum(w.get(f, 0.0) for f in feats))
                g = (p - y) * class_weight[y]
                self.bias -= LEARNING_RATE * g
                for f in feats:
                    w[f] = w.get(f, 0.0) * (1 - LEARNING_RATE * L2) - LEARNING_RATE * g

    @staticmethod
    def _sigmoid(z: float) -> float:
        if z < -30:
            return 0.0
        if z > 30:
            return 1.0
        return 1 / (1 + math.exp(-z))

    def probability(self, text: str) -> float:
        feats = features(text)
        return self._sigmoid(self.bias + sum(self.weights.get(f, 0.0) for f in feats))


@lru_cache(maxsize=4)
def get_model(exclude: tuple[str, ...] = ()) -> Model:
    return Model(training_examples(exclude))


# detector.evaluate swaps in a model trained without the file being measured
_active_exclude: tuple[str, ...] = ()


def set_excluded(names: tuple[str, ...]) -> None:
    global _active_exclude
    _active_exclude = tuple(sorted(names))


def scam_probability(text: str) -> float:
    """0.0 (reads like normal chat) to 1.0 (reads like a scam)."""
    if not (text or "").strip():
        return 0.0
    return get_model(_active_exclude).probability(text)
