import pytest


@pytest.fixture(autouse=True)
def no_real_network(monkeypatch):
    """Tests must never call the real breach service. Pretend nothing is ever breached."""
    monkeypatch.setattr("vaultpy.cli.check_pwned", lambda password, timeout=5: 0)
