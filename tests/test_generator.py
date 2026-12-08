import string

import pytest

from vaultpy.generator import SYMBOLS, check_strength, generate_password


def test_length():
    assert len(generate_password(20)) == 20


def test_contains_every_character_type():
    for _ in range(50):  # repeat, because it is random
        pw = generate_password(8)
        assert any(c in string.ascii_lowercase for c in pw)
        assert any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.digits for c in pw)
        assert any(c in SYMBOLS for c in pw)


def test_no_symbols_option():
    for _ in range(50):
        assert not any(c in SYMBOLS for c in generate_password(16, use_symbols=False))


def test_passwords_are_different_each_time():
    assert len({generate_password() for _ in range(100)}) == 100


def test_too_short_rejected():
    with pytest.raises(ValueError):
        generate_password(4)


def test_common_password_is_weak():
    label, _ = check_strength("password")
    assert label == "Weak"


def test_short_numeric_is_weak():
    assert check_strength("22793707")[0] == "Weak"


def test_repetitive_is_weak():
    assert check_strength("aaaaaaaaaaaaaaaaaaaa")[0] == "Weak"


def test_generated_password_is_very_strong():
    label, tips = check_strength(generate_password(16))
    assert label == "Very strong"
    assert tips == []
