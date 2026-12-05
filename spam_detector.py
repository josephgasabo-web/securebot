"""
Spam & AI-Phishing Detector v2.1
Author: Joseph Coclet Gasabo
Updated: December 2026

Message classifier combining:
  - A small transformer model (BERT-Tiny, fine-tuned by me on SMS spam: train_bert.py)
  - An offline fallback model (TF-IDF + Logistic Regression)
  - Pattern-based detection of polished, AI-written phishing
  - Email header analysis (SPF / DKIM / DMARC / Reply-To / domains)
  - Explainability: shows which words triggered the verdict
"""

import os
import re
import pickle
import warnings

warnings.filterwarnings("ignore")

MODEL_FILE = "spam_model.pkl"
VECT_FILE = "vectorizer.pkl"
DATA_FILE = "spam.csv"
HF_MODEL = ("my_bert_spam" if os.path.isdir("my_bert_spam")
            else "mrm8488/bert-tiny-finetuned-sms-spam-detection")


# ─────────────────────────────────────────────────────────────────────────────
#  AI-phishing pattern detection
# ─────────────────────────────────────────────────────────────────────────────
AI_PHISHING_PATTERNS = {
    "Urgency language": [
        r"\bimmediately\b", r"\burgent(ly)?\b", r"\bact now\b",
        r"\blimited time\b", r"\bexpires? (today|soon|in \d+ hours?)\b",
        r"\bwithin \d+ hours?\b", r"\bdeadline\b",
    ],
    "Impersonation attempt": [
        r"\b(apple|microsoft|google|amazon|paypal|netflix|irs|fbi|usps|fedex)\b",
        r"\byour account (has been|will be) (suspended|closed|limited|locked)\b",
        r"\bverify your (identity|account|information)\b",
        r"\bsecurity alert\b", r"\bunusual (activity|sign-in|login)\b",
    ],
    "Suspicious action requested": [
        r"\bclick (here|the link|below)\b", r"\bopen (the )?attachment\b",
        r"\bconfirm your (password|details|info(rmation)?)\b",
        r"\bupdate your (payment|billing|account)( details| information)?\b",
        r"\bscan (the|this) qr code\b", r"\bgift cards?\b",
    ],
    "Reward or lure": [
        r"\byou (have )?(won|been selected|are eligible)\b",
        r"\bcongratulations\b", r"\bclaim your\b",
        r"\bfree (gift|prize|reward|iphone|cash)\b",
    ],
    "AI-style formal phrasing": [
        r"\bplease be informed\b", r"\bkindly (note|be advised|update|verify)\b",
        r"\bthis is to notify you\b", r"\bwe (regret|wish) to inform you\b",
        r"\byour (prompt|immediate) (attention|action|response) (is )?(required|needed)\b",
        r"\bdo not (hesitate to|ignore this)\b",
    ],
}


def detect_ai_phishing(text):
    """Returns ({category: [matched phrases]}, total match count)."""
    text_lower = text.lower()
    findings = {}
    for category, patterns in AI_PHISHING_PATTERNS.items():
        matches = []
        for pattern in patterns:
            matches += [m.group(0) for m in re.finditer(pattern, text_lower)]
        if matches:
            findings[category] = list(dict.fromkeys(matches))
    return findings, sum(len(v) for v in findings.values())


# ─────────────────────────────────────────────────────────────────────────────
#  Email header analysis
# ─────────────────────────────────────────────────────────────────────────────
SUSPICIOUS_TLDS = (".xyz", ".top", ".club", ".work", ".click", ".loan", ".win",
                   ".zip", ".mov")


def extract_address(value):
    """'PayPal <Support@PayPal.com>' → 'support@paypal.com'"""
    m = re.search(r"[\w.+\-]+@[\w\-]+(\.[\w\-]+)+", value)
    return m.group(0).lower() if m else value.strip().lower()


def analyze_headers(header_text):
    flags, info = [], {}

    from_match = re.search(r"^From:\s*(.+)$", header_text, re.IGNORECASE | re.MULTILINE)
    reply_match = re.search(r"^Reply-To:\s*(.+)$", header_text, re.IGNORECASE | re.MULTILINE)
    if from_match:
        info["from"] = from_match.group(1).strip()
    if reply_match:
        info["reply_to"] = reply_match.group(1).strip()

    if from_match and reply_match:
        from_addr = extract_address(info["from"])
        reply_addr = extract_address(info["reply_to"])
        if from_addr.split("@")[-1] != reply_addr.split("@")[-1]:
            flags.append("🚨 Reply-To goes to a different domain than From "
                         "(a common phishing trick)")

    for check in ("spf", "dkim", "dmarc"):
        name = check.upper()
        if re.search(rf"\b{check}=pass\b", header_text, re.IGNORECASE):
            flags.append(f"✅ {name} passed")
        elif re.search(rf"\b{check}=(fail|softfail|none|temperror|permerror)\b",
                       header_text, re.IGNORECASE):
            flags.append(f"🚨 {name} failed: the sender may be spoofed")
        else:
            flags.append(f"⚠️  {name} result not found in the headers")

    for domain in set(re.findall(r"@([\w.\-]+)", header_text)):
        if domain.lower().endswith(SUSPICIOUS_TLDS):
            flags.append(f"🚨 Suspicious domain: {domain}")

    return info, flags


# ─────────────────────────────────────────────────────────────────────────────
#  Models
# ─────────────────────────────────────────────────────────────────────────────
def load_transformer():
    """Loads BERT-Tiny fine-tuned on SMS spam (~17 MB download on first run).
    Returns None when torch/transformers are missing or there is no internet."""
    
    try:
        from transformers import pipeline
    except ImportError:
        print("  ℹ️  transformers/torch not installed: using the offline model")
        return None
    try:
        print("  Loading transformer model...")
        clf = pipeline("text-classification", model=HF_MODEL,
                       truncation=True, max_length=512)
        print("  ✅ Transformer model loaded\n")
        return clf
    except Exception as e:  # network or download problems
        print(f"  ⚠️  Could not load transformer ({e.__class__.__name__}): "
              "using the offline model")
        return None


def load_or_train_fallback():
    """TF-IDF + Logistic Regression trained on spam.csv (Kaggle SMS dataset)."""
    if os.path.exists(MODEL_FILE) and os.path.exists(VECT_FILE):
        with open(MODEL_FILE, "rb") as f:
            model = pickle.load(f)
        with open(VECT_FILE, "rb") as f:
            vec = pickle.load(f)
        return model, vec

    if not os.path.exists(DATA_FILE):
        return None, None

    import pandas as pd
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import accuracy_score

    df = pd.read_csv(DATA_FILE, encoding="latin-1")[["v1", "v2"]]
    df.columns = ["label", "message"]
    y = df["label"].map({"spam": 1, "ham": 0})

    X_train, X_test, y_train, y_test = train_test_split(
        df["message"], y, test_size=0.2, random_state=42, stratify=y)

    vec = TfidfVectorizer(stop_words="english", max_features=8000, ngram_range=(1, 2))
    model = LogisticRegression(max_iter=1000, class_weight="balanced")
    model.fit(vec.fit_transform(X_train), y_train)

    acc = accuracy_score(y_test, model.predict(vec.transform(X_test)))
    print(f"  Offline model trained. Test accuracy: {acc * 100:.2f}%\n")

    with open(MODEL_FILE, "wb") as f:
        pickle.dump(model, f)
    with open(VECT_FILE, "wb") as f:
        pickle.dump(vec, f)
    return model, vec


def predict(text, classifier=None, model=None, vec=None):
    """Returns (is_spam, confidence %)."""
    if classifier is not None:
        result = classifier(text)[0]
        is_spam = result["label"].upper() in ("SPAM", "LABEL_1", "1")
        return is_spam, result["score"] * 100
    proba = model.predict_proba(vec.transform([text]))[0]
    pred = int(proba[1] >= 0.5)
    return bool(pred), proba[pred] * 100


# ─────────────────────────────────────────────────────────────────────────────
#  Explainability
# ─────────────────────────────────────────────────────────────────────────────
SPAM_KEYWORDS = [
    "free", "win", "winner", "won", "prize", "cash", "click", "urgent",
    "congratulations", "selected", "offer", "claim", "limited", "exclusive",
    "guaranteed", "risk-free", "buy now", "order now", "verify", "confirm",
    "suspended", "password", "login", "immediately", "act now", "expires",
    "last chance", "dear customer", "gift card",
]


def explain_prediction(text):
    """Whole-word matches only, so 'win' does not match 'window'."""
    text_lower = text.lower()
    return [kw for kw in SPAM_KEYWORDS
            if re.search(rf"\b{re.escape(kw)}\b", text_lower)]


# ─────────────────────────────────────────────────────────────────────────────
#  Display
# ─────────────────────────────────────────────────────────────────────────────
def analyze_message(text, classifier, model, vec):
    is_spam, confidence = predict(text, classifier, model, vec)
    findings, phishing_score = detect_ai_phishing(text)
    keywords = explain_prediction(text)

    # Pattern evidence can raise a verdict the model missed
    if not is_spam and phishing_score >= 3:
        verdict = "⚠️  SUSPICIOUS (model says OK, but phishing patterns found)"
    elif is_spam:
        verdict = "🚨 SPAM / PHISHING"
    else:
        verdict = "✅ LEGITIMATE"

    print("\n" + "=" * 60)
    short = text[:60] + "..." if len(text) > 60 else text
    print(f"  Message    : \"{short}\"")
    print(f"  Verdict    : {verdict}")
    print(f"  Model conf.: {confidence:.1f}%")
    if phishing_score >= 3:
        print("  🤖 HIGH phishing-pattern risk")
    elif phishing_score >= 1:
        print("  🤖 Some phishing patterns present")

    if keywords:
        print("-" * 60)
        print(f"  🔍 Trigger words: {', '.join(keywords)}")
    if findings:
        print("-" * 60)
        print("  🤖 Phishing pattern analysis:")
        for category, phrases in findings.items():
            print(f"    ⚠️  {category}: {', '.join(phrases[:3])}")
    print("=" * 60)


SAMPLE_MESSAGES = [
    "WINNER! You have been selected for a FREE iPhone. Click here now to claim!",
    "Hey, are we still meeting for lunch tomorrow at noon?",
    "Kindly be advised that your account has been suspended. Verify your identity immediately.",
    "Can you review the pull request I opened this morning?",
    "Your Netflix subscription expires today. Update your billing details to avoid interruption.",
]


def read_headers():
    print("Paste the email headers, then press Enter on an empty line:")
    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    info, flags = analyze_headers("\n".join(lines))
    print("\n  📨 Header analysis:")
    if "from" in info:
        print(f"  From     : {info['from']}")
    if "reply_to" in info:
        print(f"  Reply-To : {info['reply_to']}")
    for flag in flags:
        print(f"  {flag}")
    print()


def main():
    print("\n📧 Spam & AI-Phishing Detector v2.1\n")

    classifier = load_transformer()
    model = vec = None
    if classifier is None:
        model, vec = load_or_train_fallback()
        if model is None:
            print("❌ No model available. Install transformers + torch, or put "
                  "spam.csv in this folder (see README).")
            return

    print("Sample predictions:")
    for msg in SAMPLE_MESSAGES:
        analyze_message(msg, classifier, model, vec)

    print("\nCommands: type a message, 'header' to check email headers, 'quit' to exit\n")
    while True:
        text = input("> ").strip()
        if text.lower() == "quit":
            print("\nStay safe online! 👋\n")
            break
        if text.lower() == "header":
            read_headers()
        elif text:
            analyze_message(text, classifier, model, vec)


if __name__ == "__main__":
    main()
