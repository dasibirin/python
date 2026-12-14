# -*- coding: utf-8 -*-
"""בדיקות יחידה ל-vault_guard.py (pytest).

כל בדיקה עובדת בתיקייה זמנית נפרדת (tmp_path) - לא נוגעים בקבצי הפרויקט.
הרצה:  python -m pytest test_vault_guard.py -v
"""

import pytest

import vault_guard as vg

PASS = "Master-Pass-1"
PLAIN = b"API_KEY=dummy-key-1\nDB_PASS=dummy-pass-1\n"


@pytest.fixture()
def src(tmp_path):
    p = tmp_path / "prod_secrets.txt"
    p.write_bytes(PLAIN)
    return p


def test_lock_creates_vault_and_deletes_source(src):
    vault = vg.lock(str(src), PASS)
    assert vault.endswith(".vault")
    assert src.exists() is False
    assert vg.unlock(vault, PASS) == PLAIN


def test_wrong_passphrase_is_rejected(src):
    vault = vg.lock(str(src), PASS)
    with pytest.raises(vg.VaultError):
        vg.unlock(vault, "Wrong-Pass")


def test_single_bit_flip_in_ciphertext_is_rejected(src):
    vault = vg.lock(str(src), PASS)
    data = bytearray(open(vault, "rb").read())
    data[-1] ^= 0x01          # שינוי ביט אחד בתג ה-GCM
    open(vault, "wb").write(data)
    with pytest.raises(vg.VaultError):
        vg.unlock(vault, PASS)


def test_single_bit_flip_in_header_is_rejected(src):
    vault = vg.lock(str(src), PASS)
    data = bytearray(open(vault, "rb").read())
    data[12] ^= 0x01          # ביט בתוך ה-salt
    open(vault, "wb").write(data)
    with pytest.raises(vg.VaultError):
        vg.unlock(vault, PASS)


def test_same_input_twice_gives_different_ciphertext(src, tmp_path):
    other = tmp_path / "second.txt"
    other.write_bytes(PLAIN)
    v1 = open(vg.lock(str(src), PASS), "rb").read()
    v2 = open(vg.lock(str(other), PASS), "rb").read()
    assert v1 != v2           # salt + nonce אקראיים בכל נעילה


def test_empty_passphrase_rejected(src):
    with pytest.raises(vg.VaultError):
        vg.lock(str(src), "")
    assert src.exists()       # לא נגענו בקובץ המקורי


def test_lock_refuses_to_overwrite_existing_vault(src):
    vg.lock(str(src), PASS)
    src.write_bytes(PLAIN)    # יוצרים מחדש קובץ לעוד ניסיון
    with pytest.raises(vg.VaultError):
        vg.lock(str(src), PASS)


def test_binary_roundtrip(tmp_path):
    p = tmp_path / "bin.dat"
    raw = bytes(range(256)) * 10
    p.write_bytes(raw)
    vault = vg.lock(str(p), PASS)
    assert vg.unlock(vault, PASS) == raw


def test_garbage_file_rejected(tmp_path):
    p = tmp_path / "junk.vault"
    p.write_bytes(b"\x00" * 100)
    with pytest.raises(vg.VaultError):
        vg.unlock(str(p), PASS)
