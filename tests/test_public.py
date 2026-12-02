"""Public smoke tests for CTAP2 large blob storage."""

from __future__ import annotations

import pytest

from fido2blob import (
    abort_write,
    begin_write,
    blob_state,
    commit_write,
    limits,
    read_blob,
    register_credential,
    run_large_blob,
    write_chunk,
)


def seed():
    store = {"credentials": {}, "sessions": {}}
    register_credential(store, "cred-a")
    opened = begin_write(store, "cred-a", 10)
    write_chunk(store, opened["token"], 0, b"01234")
    write_chunk(store, opened["token"], 5, b"56789")
    commit_write(store, opened["token"])
    return store


def open_sessions(store):
    return [key for key, value in store["sessions"].items() if value["state"] == "open"]


def test_limits_follow_the_mode() -> None:
    default = limits()
    assert default["mode"] == "default"
    assert (default["max_size"], default["max_chunk"], default["max_chunks"]) == (4096, 512, 16)
    strict = limits("strict")
    assert (strict["max_size"], strict["max_chunk"], strict["max_chunks"]) == (1024, 256, 4)
    with pytest.raises(ValueError):
        limits("tiny")


def test_write_session_commits_and_reads_back() -> None:
    store = {"credentials": {}, "sessions": {}}
    register_credential(store, "cred-a")
    opened = begin_write(store, "cred-a", 10)
    assert opened["state"] == "open"
    assert opened["size"] == 10
    assert write_chunk(store, opened["token"], 0, b"01234")["written"] == 5
    assert write_chunk(store, opened["token"], 5, b"56789")["written"] == 10
    assert blob_state(store, opened["token"]) == {
        "token": opened["token"],
        "written": 10,
        "size": 10,
        "state": "open",
    }
    done = commit_write(store, opened["token"])
    assert done["state"] == "committed"
    assert done["size"] == 10
    assert done["generation"] == 1
    view = read_blob(store, "cred-a")
    assert view["blob"] == b"0123456789"
    assert view["size"] == 10
    assert view["generation"] == 1
    assert blob_state(store, opened["token"])["state"] == "committed"
    assert store["sessions"][opened["token"]]["state"] == "committed"


def test_chunk_offsets_and_limits() -> None:
    store = {"credentials": {}, "sessions": {}}
    register_credential(store, "cred-a")
    opened = begin_write(store, "cred-a", 6)
    token = opened["token"]
    with pytest.raises(ValueError):
        write_chunk(store, token, 3, b"abc")
    with pytest.raises(ValueError):
        write_chunk(store, token, 0, b"x" * 513)
    with pytest.raises(ValueError):
        write_chunk(store, token, 0, b"x" * 7)
    assert write_chunk(store, token, 0, b"abc")["written"] == 3
    with pytest.raises(ValueError):
        write_chunk(store, token, 0, b"def")
    with pytest.raises(ValueError):
        write_chunk(store, token, 4, b"def")
    assert write_chunk(store, token, 3, b"def")["written"] == 6
    assert blob_state(store, token)["written"] == 6


def test_commit_needs_the_full_declared_size() -> None:
    store = seed()
    opened = begin_write(store, "cred-a", 8)
    token = opened["token"]
    write_chunk(store, token, 0, b"abcd")
    with pytest.raises(ValueError):
        commit_write(store, token)
    assert read_blob(store, "cred-a")["blob"] == b"0123456789"
    assert abort_write(store, token) == {"state": "aborted", "credential_id": "cred-a"}
    with pytest.raises(KeyError):
        blob_state(store, token)
    assert read_blob(store, "cred-a")["blob"] == b"0123456789"
    assert read_blob(store, "cred-a")["generation"] == 1


def test_pipeline_commits_and_rolls_back() -> None:
    store = seed()
    result = run_large_blob(
        store,
        "cred-a",
        12,
        [(0, b"xxx"), (3, b"yyy"), (6, b"zzz"), (9, b"www")],
        now=5,
    )
    assert result["state"] == "committed"
    assert result["stage"] == "settle"
    assert result["stages"] == ["open", "append", "verify", "commit", "settle"]
    assert result["size"] == 12
    assert result["generation"] == 2
    assert read_blob(store, "cred-a")["blob"] == b"xxxyyyzzzwww"
    refused = run_large_blob(store, "cred-a", 12, [(0, b"xxx")], now=6)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "verify"
    assert refused["reason"] == "size_mismatch"
    assert refused["stages"] == ["open", "append", "verify"]
    assert refused["digest"] is None
    assert open_sessions(store) == []
    assert read_blob(store, "cred-a")["blob"] == b"xxxyyyzzzwww"
    strict = run_large_blob(store, "cred-a", 2048, [], mode="strict")
    assert strict["stage"] == "open"
    assert strict["reason"] == "too_large"