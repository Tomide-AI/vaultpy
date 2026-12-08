import urllib.error

import pytest

from vaultpy import breach
from vaultpy.breach import BreachCheckError, check_pwned, parse_range_response, sha1_parts


def test_sha1_split():
    # SHA-1 of "password" is a well-known value
    prefix, suffix = sha1_parts("password")
    assert prefix == "5BAA6"
    assert suffix == "1E4C9B93F3F0682250B6CF8331B7EE68FD8"


def test_parse_finds_match():
    text = "0000AAAA:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\nFFFF:1"
    assert parse_range_response(text, "1E4C9B93F3F0682250B6CF8331B7EE68FD8") == 9545824


def test_parse_no_match():
    assert parse_range_response("AAAA:1\r\nBBBB:2", "CCCC") == 0


def test_padding_entries_count_as_zero():
    assert parse_range_response("1E4C9B93F3F0682250B6CF8331B7EE68FD8:0", "1E4C9B93F3F0682250B6CF8331B7EE68FD8") == 0


class FakeResponse:
    def __init__(self, text):
        self.text = text

    def read(self):
        return self.text.encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_check_pwned_only_sends_prefix(monkeypatch):
    seen = {}

    def fake_urlopen(request, timeout):
        seen["url"] = request.full_url
        return FakeResponse("1E4C9B93F3F0682250B6CF8331B7EE68FD8:42")

    monkeypatch.setattr(breach.urllib.request, "urlopen", fake_urlopen)
    assert check_pwned("password") == 42
    assert seen["url"].endswith("/range/5BAA6")  # only 5 characters sent
    assert "1E4C9B93" not in seen["url"]          # the rest of the hash is never sent


def test_network_failure_raises_clean_error(monkeypatch):
    def boom(request, timeout):
        raise urllib.error.URLError("no internet")

    monkeypatch.setattr(breach.urllib.request, "urlopen", boom)
    with pytest.raises(BreachCheckError):
        check_pwned("anything")
