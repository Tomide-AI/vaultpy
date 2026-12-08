"""Check whether a password has appeared in a known data breach (Have I Been Pwned).

Privacy: we use the k-anonymity "range" API. Only the first 5 characters of the
password's SHA-1 hash are sent. The service replies with every hash suffix that
starts with those 5 characters, and we look for ours locally. The password and
its full hash never leave this computer.
"""
import hashlib
import urllib.error
import urllib.request

API_URL = "https://api.pwnedpasswords.com/range/"


class BreachCheckError(Exception):
    """The breach service could not be reached."""


def sha1_parts(password: str) -> tuple[str, str]:
    """Return (first 5 chars, remaining chars) of the password's SHA-1 hash."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def parse_range_response(text: str, suffix: str) -> int:
    """Look for our hash suffix in the service's reply. Returns the breach count (0 = not found)."""
    for line in text.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix:
            return int(count.strip() or 0)
    return 0


def check_pwned(password: str, timeout: float = 5) -> int:
    """How many times this password appears in known breaches (0 = not found)."""
    prefix, suffix = sha1_parts(password)
    request = urllib.request.Request(
        API_URL + prefix,
        headers={"User-Agent": "VaultPy-learning-project", "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            text = response.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise BreachCheckError(f"Could not reach the breach service: {error}")
    return parse_range_response(text, suffix)
