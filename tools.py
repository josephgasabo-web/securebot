"""
Tools the chatbot can decide to call. They reuse code from Joseph's two
earlier projects (password_checker.py and spam_detector.py, copied into
this folder).

Ollama builds each tool's description for the model from the function's
name, type hints and docstring, so the docstrings below matter.
"""

from password_checker import check_password_strength, check_hibp
from spam_detector import detect_ai_phishing, explain_prediction, analyze_headers


def check_password(password: str) -> dict:
    """
    Check how strong a password is and whether it appears in known data breaches.
    Use this only when the user asks you to check a specific password.

    Args:
      password: The exact password the user wants checked

    Returns:
      Strength rating, score, breach status and improvement tips
    """
    result = check_password_strength(password)
    breached, count = check_hibp(password)

    if breached is None:
        breach = "Could not reach the breach database (no internet connection)"
    elif breached:
        breach = f"FOUND in data breaches {count:,} times. It must not be used."
    else:
        breach = "Not found in known data breaches"

    rating = result["label"].split(" ", 1)[-1]
    if breached:
        rating = "VERY WEAK (found in breaches)"

    # The password itself is never returned, so it cannot leak into the answer
    return {
        "rating": rating,
        "score": f"{result['score']}/{result['max_score']}",
        "length": len(password),
        "is_passphrase": result["passphrase"],
        "breach_check": breach,
        "strengths": [s.lstrip("✅ ").strip() for s in result["passed_checks"]],
        "tips": [t.lstrip("❌💡 ").strip() for t in result["suggestions"]],
    }


def check_message(message: str) -> dict:
    """
    Scan an email or text message for phishing and scam warning signs.
    Use this when the user pastes a message or email and asks whether it is
    safe, suspicious, spam, or a scam. Include any email headers they pasted.

    Args:
      message: The full text of the message, including headers if provided

    Returns:
      Risk level, phishing patterns found, trigger words and header checks
    """
    findings, score = detect_ai_phishing(message)
    keywords = explain_prediction(message)

    if score >= 3:
        risk = "HIGH"
    elif score >= 1 or len(keywords) >= 3:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    report = {
        "risk_level": risk,
        "phishing_patterns": findings,
        "trigger_words": keywords,
        "note": "Pattern-based scan. A LOW result does not guarantee a message is safe.",
    }

    looks_like_headers = any(h in message.lower()
                             for h in ("from:", "reply-to:", "spf=", "dkim=", "dmarc="))
    if looks_like_headers:
        _, flags = analyze_headers(message)
        report["header_checks"] = [f.lstrip("✅🚨⚠️ ").strip() for f in flags]

    return report


# Name → function, used by the chatbot to run the tool the model asks for
TOOLS = {
    "check_password": check_password,
    "check_message": check_message,
}
