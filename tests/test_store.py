import sqlite3
import stat

import pytest

from exposure_graph.auth.accounts import MemoryBackend
from exposure_graph.store import KEY_NAME, ProfileStore, StoreError

PAYLOAD = {"profile": {"score": {"overall": 42.0}}, "secret_looking": "2023 Tax Return.pdf"}


@pytest.fixture
def store(tmp_path):
    return ProfileStore(MemoryBackend(), home=tmp_path / "eg")


def test_round_trip_and_listing(store):
    store.save("s1", 100.0, PAYLOAD)
    store.save("s2", 200.0, {"n": 2})
    assert store.load("s1") == PAYLOAD
    assert store.list() == [("s2", 200.0), ("s1", 100.0)]
    assert store.latest()[0] == "s2"


def test_file_is_private_and_content_is_not_in_clear(store):
    store.save("s1", 100.0, PAYLOAD)
    raw = store.path.read_bytes()
    assert b"Tax Return" not in raw and b"overall" not in raw
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.home.stat().st_mode) == 0o700
    assert KEY_NAME in store.secrets.data


def test_tampering_and_row_swapping_are_detected(store):
    store.save("s1", 100.0, {"a": 1})
    store.save("s2", 200.0, {"b": 2})
    conn = sqlite3.connect(store.path)
    blob_s2 = conn.execute("SELECT blob FROM scans WHERE id='s2'").fetchone()[0]
    conn.execute("UPDATE scans SET blob=? WHERE id='s1'", (blob_s2,))  # move s2's ciphertext to s1
    conn.commit()
    conn.close()
    with pytest.raises(StoreError, match="authentication"):
        store.load("s1")


def test_missing_key_is_reported_not_silently_replaced(store):
    store.save("s1", 100.0, {"a": 1})
    store.secrets.delete(KEY_NAME)
    with pytest.raises(StoreError, match="missing"):
        store.load("s1")
    with pytest.raises(StoreError, match="missing"):
        store.save("s2", 200.0, {"b": 2})


def test_delete_one_and_delete_all_shreds_key(store):
    store.save("s1", 100.0, {"a": 1})
    store.save("s2", 200.0, {"b": 2})
    assert store.delete("s1") and not store.delete("nope")
    assert [s for s, _ in store.list()] == ["s2"]
    store.delete_all()
    assert not store.path.exists() and KEY_NAME not in store.secrets.data
    assert store.list() == []


def test_unknown_scan(store):
    with pytest.raises(KeyError):
        store.load("missing")
