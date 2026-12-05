"""
Password Strength Checker v2.1
Author: Joseph Coclet Gasabo
Updated: December 2026

A password analysis tool aligned with NIST SP 800-63B-4 (final, July 2025):
  - Length-first scoring (15+ characters for a password used on its own)
  - Composition is a small bonus, never a requirement
  - Blocklist check that sees through common substitutions (P@ssw0rd = password)
  - Have I Been Pwned breach check using k-anonymity
  - Secure password and passphrase generator
"""

import re
import string
import getpass
import hashlib
import secrets
import urllib.request
import urllib.error


# ── Blocklist of common base words ─────────────────────────────────────────────
COMMON_WORDS = [
    "password", "passwd", "123456", "qwerty", "abc123", "letmein", "welcome",
    "monkey", "dragon", "master", "iloveyou", "admin", "login", "shadow",
    "sunshine", "football", "baseball", "princess", "trustno1", "superman",
    "batman", "starwars", "whatever", "freedom", "summer", "winter", "spring",
    "autumn", "secret", "changeme", "default", "access",
]

# Common character substitutions attackers try automatically
LEET_MAP = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i",
                          "0": "o", "$": "s", "5": "s", "7": "t", "+": "t"})

KEYBOARD_RUNS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
                 "abcdefghijklmnopqrstuvwxyz"]


# ─────────────────────────────────────────────────────────────────────────────
#  Have I Been Pwned check (k-anonymity: your password never leaves your machine)
# ─────────────────────────────────────────────────────────────────────────────
def check_hibp(password):
    """
    1. Hash the password with SHA-1 locally
    2. Send only the first 5 characters of the hash to the API
    3. The API returns every hash suffix that starts with those 5 characters
    4. Compare locally
    Returns (breached, count). breached is None if the API could not be reached.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        req = urllib.request.Request(url, headers={"User-Agent": "PasswordChecker/2.1"})
        with urllib.request.urlopen(req, timeout=5) as response:
            body = response.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError):
        return None, 0

    for line in body.splitlines():
        h, _, count = line.partition(":")
        if h == suffix:
            return True, int(count)
    return False, 0


# ─────────────────────────────────────────────────────────────────────────────
#  Pattern helpers
# ─────────────────────────────────────────────────────────────────────────────
def is_passphrase(password):
    """3+ words of 3+ letters separated by spaces, hyphens, underscores or dots."""
    words = [w for w in re.split(r"[\s\-_.]+", password.strip()) if len(w) >= 3]
    return len(words) >= 3


def normalize(password):
    """Lowercase, undo common substitutions, and drop non-letters."""
    return re.sub(r"[^a-z]", "", password.lower().translate(LEET_MAP))


def find_blocklisted_word(password):
    base = normalize(password)
    for word in COMMON_WORDS:
        if word.isalpha() and word in base:
            return word
    lowered = password.lower()
    for word in COMMON_WORDS:
        if not word.isalpha() and word in lowered:
            return word
    return None


def find_weak_patterns(password):
    """Returns a list of predictable patterns found in the password."""
    found = []
    lowered = password.lower()

    if re.search(r"(.)\1{2,}", password):
        found.append("repeated characters (e.g. 'aaa')")

    for run in KEYBOARD_RUNS:
        for i in range(len(run) - 3):
            if run[i:i + 4] in lowered:
                found.append(f"keyboard or alphabet sequence ('{run[i:i + 4]}')")
                break
        else:
            continue
        break

    for i in range(len(password) - 2):
        a, b, c = password[i:i + 3]
        if a.isdigit() and b.isdigit() and c.isdigit():
            step = int(b) - int(a)
            if step in (1, -1) and int(c) - int(b) == step:
                found.append(f"a number sequence ('{a}{b}{c}')")
                break

    if re.search(r"(19|20)\d{2}", password):
        found.append("a year (e.g. 2024), which attackers guess first")

    return found


# ─────────────────────────────────────────────────────────────────────────────
#  Strength analysis
# ─────────────────────────────────────────────────────────────────────────────
def check_password_strength(password):
    """
    Scores a password out of 7.
      Length (up to 4 points)  8 / 12 / 15 / 20+ characters
      Variety (1 point)        3+ character types; a bonus, not a rule
      Not a common word (1)    survives the substitution-aware blocklist
      No weak patterns (1)     no repeats, sequences (like qwer or 123) or years
    A blocklisted base word caps the result at WEAK.
    """
    score = 0
    good, tips = [], []
    length = len(password)
    passphrase = is_passphrase(password)

    if passphrase:
        good.append("✅ Passphrase detected: easy to remember and hard to crack")

    # Length
    for threshold in (8, 12, 15, 20):
        if length >= threshold:
            score += 1
    if length >= 20:
        good.append(f"✅ {length} characters: excellent length")
    elif length >= 15:
        good.append(f"✅ {length} characters: meets NIST's 15-character minimum")
        tips.append("💡 20+ characters would make it even stronger")
    elif length >= 8:
        tips.append(f"❌ Only {length} characters. NIST requires 15+ when a "
                    "password is your only login factor")
    else:
        tips.append(f"❌ Only {length} characters. Use at least 15")

    # Variety (bonus)
    types = sum([bool(re.search(r"[a-z]", password)),
                 bool(re.search(r"[A-Z]", password)),
                 bool(re.search(r"\d", password)),
                 any(c in string.punctuation or c == " " for c in password)])
    if types >= 3:
        score += 1
        good.append("✅ Good mix of character types")
    elif not passphrase:
        tips.append("💡 Mixing in numbers or symbols adds a little strength, "
                    "but length matters far more")

    # Blocklist
    blocked = find_blocklisted_word(password)
    if blocked is None:
        score += 1
        good.append("✅ Not based on a common password word")
    else:
        tips.append(f"❌ Built on the common word '{blocked}'. Swapping letters "
                    "for symbols (like @ for a) does not fool attackers")

    # Patterns
    patterns = find_weak_patterns(password)
    if not patterns:
        score += 1
        good.append("✅ No predictable patterns")
    else:
        for p in patterns:
            tips.append(f"❌ Contains {p}")

    # Label
    if score <= 2:
        label = "🔴 VERY WEAK"
    elif score == 3:
        label = "🟠 WEAK"
    elif score == 4:
        label = "🟡 MODERATE"
    elif score <= 6:
        label = "🔵 STRONG"
    else:
        label = "🟢 VERY STRONG"

    if blocked is not None and score > 3:
        label = "🟠 WEAK"

    return {"score": score, "max_score": 7, "label": label,
            "suggestions": tips, "passed_checks": good, "passphrase": passphrase}


# ─────────────────────────────────────────────────────────────────────────────
#  Generator
# ─────────────────────────────────────────────────────────────────────────────
# For production use, swap in the EFF large wordlist (7,776 words).
WORD_LIST = sorted(set("""
apple bridge castle dagger eagle forest giant harbor island jungle kernel
lantern marble nebula ocean palace quartz river silver thunder umbrella valley
whisper yellow zephyr beacon canyon delta ember falcon glacier horizon iron
jasper knight laser meteor nova orbit phantom quantum radar storm titan vortex
wolf anchor badger cactus dolphin engine feather garden hammer igloo jacket
kitten ladder magnet napkin oyster pepper rabbit saddle tiger velvet walnut
yogurt zebra acorn bamboo candle desert elbow fabric goblet hollow insect jelly
kettle lemon mitten noodle orchid pillow quiver rocket sponge tunnel violet
wagon basket cookie donkey fossil guitar helmet jigsaw koala lizard muffin
nickel otter parrot quilt ribbon spider tomato urchin vessel window bottle
carpet dragon eraser flower ginger honey ivory jewel kayak lobster mango needle
olive pencil raven salmon tablet unicorn violin waffle blanket comet dinner
echo fiddle gravel hiking jumbo kiwi lagoon mosaic nectar onion pebble riddle
sketch timber upbeat vanilla wizard bucket circus domino estate frost galaxy
hazel indigo jaguar karma lotus meadow nugget opera piano rumble shadow tulip
vapor willow cobalt cinder copper crystal summit sparrow pumpkin puzzle prism
mammoth marsh mirror maple lunar lilac kingdom juniper harvest granite
""".split()))


def generate_password(mode="strong", length=20):
    """
    strong     → 20 random characters from letters, digits and symbols
    passphrase → 5 random words + number + symbol
    pin        → 6-digit PIN
    Uses the `secrets` module (cryptographically secure randomness).
    """
    if mode == "passphrase":
        words = [secrets.choice(WORD_LIST) for _ in range(5)]
        return "-".join(words) + f"-{secrets.randbelow(100)}{secrets.choice('!@#$%&*')}"

    if mode == "pin":
        return "".join(str(secrets.randbelow(10)) for _ in range(6))

    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if (re.search(r"[A-Z]", pwd) and re.search(r"[a-z]", pwd)
                and re.search(r"\d", pwd) and re.search(r"[!@#$%^&*()\-_=+]", pwd)):
            return pwd


# ─────────────────────────────────────────────────────────────────────────────
#  Display
# ─────────────────────────────────────────────────────────────────────────────
def display_result(password, result, breached, count):
    filled = "█" * result["score"]
    empty = "░" * (result["max_score"] - result["score"])
    label = result["label"]
    if breached:
        label = "🔴 VERY WEAK (found in breaches)"

    print("\n" + "=" * 58)
    print("  🔐 PASSWORD STRENGTH CHECKER v2.1")
    print("=" * 58)
    print(f"  Input    : {'*' * len(password)}")
    if result["passphrase"]:
        print("  Type     : Passphrase")
    print(f"  Strength : {label}")
    print(f"  Score    : {result['score']}/{result['max_score']}")
    print(f"  [{filled}{empty}]")
    print("-" * 58)

    if breached is None:
        print("  🌐 Breach check: ⚠️  Could not reach Have I Been Pwned")
    elif breached:
        print(f"  🌐 Breach check: 🚨 Seen {count:,} times in data breaches!")
        print("       → Never use this password. Attackers try it first.")
    else:
        print("  🌐 Breach check: ✅ Not found in known data breaches")

    print("-" * 58)
    if result["passed_checks"]:
        print("\n  What's good:")
        for line in result["passed_checks"]:
            print(f"    {line}")
    if result["suggestions"]:
        print("\n  How to improve:")
        for line in result["suggestions"]:
            print(f"    {line}")
    print("=" * 58 + "\n")


def generator_menu():
    print("\n  🎲 PASSWORD GENERATOR")
    print("  [1] Strong random password (20 characters)")
    print("  [2] Passphrase (recommended, easy to remember)")
    print("  [3] 6-digit PIN")
    print("  [4] Back\n")

    choice = input("  Choose: ").strip()
    modes = {"1": "strong", "2": "passphrase", "3": "pin"}
    if choice in modes:
        print(f"\n  Generated: {generate_password(modes[choice])}\n")


# ─────────────────────────────────────────────────────────────────────────────
#  Main
# ─────────────────────────────────────────────────────────────────────────────
def main():
    print("\n🔐 Password Strength Checker v2.1")
    print("   Aligned with NIST SP 800-63B-4 (2025)")
    print("   Type 'generate' for a secure password, 'quit' to exit\n")

    while True:
        # getpass hides what you type, so the password never shows on screen
        user_input = getpass.getpass("Enter a password to check (hidden): ")

        if user_input.strip().lower() == "quit":
            print("\nStay secure! 👋\n")
            break
        if user_input.strip().lower() == "generate":
            generator_menu()
            continue
        if not user_input:
            print("⚠️  Please enter something.\n")
            continue

        result = check_password_strength(user_input)
        print("\n  🌐 Checking Have I Been Pwned...")
        breached, count = check_hibp(user_input)
        display_result(user_input, result, breached, count)


if __name__ == "__main__":
    main()
