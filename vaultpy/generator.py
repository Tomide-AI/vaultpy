"""Password generator and strength checker."""
import secrets
import string

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
MIN_LENGTH = 8

# A tiny sample of very common passwords. Real attackers try these first.
COMMON_PASSWORDS = {
    "password", "password1", "123456", "12345678", "123456789", "qwerty",
    "letmein", "admin", "welcome", "iloveyou", "abc123", "111111",
}


def generate_password(length: int = 16, use_symbols: bool = True) -> str:
    """Make a random password. Uses `secrets` (safe for security), never `random`."""
    if length < MIN_LENGTH:
        raise ValueError(f"Length must be at least {MIN_LENGTH}.")
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if use_symbols:
        groups.append(SYMBOLS)
    # Guarantee at least one character from every group...
    chars = [secrets.choice(group) for group in groups]
    # ...then fill the rest from all groups combined.
    pool = "".join(groups)
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    # Shuffle so the guaranteed characters are not always at the front.
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def check_strength(password: str) -> tuple[str, list[str]]:
    """Return (label, tips). Label is Weak, Fair, Good, Strong or Very strong."""
    if password.lower() in COMMON_PASSWORDS:
        return "Weak", ["This is one of the most common passwords. Attackers try it first."]

    tips = []
    score = 0

    # Length points (0 to 3)
    if len(password) >= 8:
        score += 1
    else:
        tips.append("Use at least 8 characters.")
    if len(password) >= 12:
        score += 1
    if len(password) >= 16:
        score += 1
    if 8 <= len(password) < 16:
        tips.append("Longer is stronger: aim for 16 or more characters.")

    # Variety points (0 to 2)
    classes = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ])
    if classes >= 2:
        score += 1
    if classes == 4:
        score += 1
    if classes < 4:
        tips.append("Mix lowercase, UPPERCASE, numbers and symbols.")

    # Very repetitive passwords like "aaaaaaaaaaaa" are weak whatever their length.
    if len(set(password)) <= 3:
        score = min(score, 1)
        tips.append("Avoid repeating the same few characters.")

    labels = ["Weak", "Weak", "Fair", "Good", "Strong", "Very strong"]
    return labels[score], tips
