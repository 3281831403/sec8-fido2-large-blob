"""CTAP2 large blob storage with chunked writes.

A credential owns one committed blob and a generation counter.  A write is a
session: it declares a total size and an optional digest, receives chunks whose
offsets must run from zero without gaps or overlaps, and only a session that has
received exactly the declared number of bytes may commit.  Reading always sees
the last committed blob, never the bytes of an open session, and aborting a
session leaves the committed blob and its generation untouched.  The staged
pipeline walks open, append, verify, commit and settle, and a refusal rolls the
session back so nothing stays half written.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid large blob object"

STAGES = ["open", "append", "verify", "commit", "settle"]

MODES = {
    "default": {"max_size": 4096, "max_chunk": 512, "max_chunks": 16},
    "strict": {"max_size": 1024, "max_chunk": 256, "max_chunks": 4},
}
DEFAULT_MODE = "default"

RESERVED = frozenset(" &=?#")


def limits(mode=DEFAULT_MODE):
    """Return the caps that a write in this mode must obey."""
    if mode not in MODES:
        raise ValueError(ERROR)
    entry = MODES[mode]
    return {
        "mode": mode,
        "max_size": entry["max_size"],
        "max_chunk": entry["max_chunk"],
        "max_chunks": entry["max_chunks"],
    }


def _check_id(value):
    text = str(value)
    if not 1 <= len(text) <= 64:
        raise ValueError(ERROR)
    if not text.isascii() or not text.isprintable() or any(item in RESERVED for item in text):
        raise ValueError(ERROR)
    return text


def register_credential(store, credential_id):
    """Register one credential with no committed blob."""
    key = _check_id(credential_id)
    if key in store["credentials"]:
        raise ValueError(ERROR)
    store["credentials"][key] = {"blob": None, "generation": 0}
    return key


def begin_write(store, credential_id, size, digest=None, now=0, mode=DEFAULT_MODE):
    """Open a write session that must receive exactly this many bytes."""
    caps = limits(mode)
    key = _check_id(credential_id)
    if key not in store["credentials"]:
        raise KeyError(key)
    size = int(size)
    if not 0 <= size <= caps["max_size"]:
        raise ValueError(ERROR)
    if digest is not None:
        digest = str(digest).lower()
        if len(digest) != 64 or any(item not in "0123456789abcdef" for item in digest):
            raise ValueError(ERROR)
    raw = "%s|%d|%s|%d|%d" % (key, size, digest, int(now), len(store["sessions"]))
    token = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    if token in store["sessions"]:
        raise ValueError(ERROR)
    store["sessions"][token] = {
        "credential_id": key,
        "size": size,
        "digest": digest,
        "buffer": bytearray(),
        "written": 0,
        "max_chunk": caps["max_chunk"],
        "state": "open",
    }
    return {"token": token, "size": size, "state": "open"}


def _session(store, token):
    session = store["sessions"].get(str(token))
    if session is None:
        raise KeyError(str(token))
    if session["state"] != "open":
        raise ValueError(ERROR)
    return session


def write_chunk(store, token, offset, data):
    """Append one chunk at the next expected offset."""
    session = _session(store, token)
    payload = bytes(data)
    if len(payload) > session["max_chunk"]:
        raise ValueError(ERROR)
    if int(offset) != session["written"]:
        raise ValueError(ERROR)
    if session["written"] + len(payload) > session["size"]:
        raise ValueError(ERROR)
    session["buffer"].extend(payload)
    session["written"] += len(payload)
    return {"state": "written", "written": session["written"], "size": session["size"]}


def commit_write(store, token):
    """Commit a session that received exactly its declared size."""
    session = _session(store, token)
    if session["written"] != session["size"]:
        raise ValueError(ERROR)
    payload = bytes(session["buffer"])
    if session["digest"] is not None:
        if hashlib.sha256(payload).hexdigest() != session["digest"]:
            raise ValueError(ERROR)
    credential = store["credentials"][session["credential_id"]]
    credential["blob"] = payload
    credential["generation"] += 1
    session["state"] = "committed"
    return {
        "state": "committed",
        "size": len(payload),
        "generation": credential["generation"],
        "digest": hashlib.sha256(payload).hexdigest(),
    }


def abort_write(store, token):
    """Drop an open session and keep the committed blob as it was."""
    session = _session(store, token)
    session["state"] = "aborted"
    del store["sessions"][str(token)]
    return {"state": "aborted", "credential_id": session["credential_id"]}


def read_blob(store, credential_id):
    """Return the last committed blob of a credential."""
    key = _check_id(credential_id)
    credential = store["credentials"].get(key)
    if credential is None:
        raise KeyError(key)
    blob = credential["blob"]
    return {
        "credential_id": key,
        "blob": blob,
        "size": 0 if blob is None else len(blob),
        "generation": credential["generation"],
    }


def blob_state(store, token):
    """Progress of one write session."""
    session = store["sessions"].get(str(token))
    if session is None:
        raise KeyError(str(token))
    return {
        "token": str(token),
        "written": session["written"],
        "size": session["size"],
        "state": session["state"],
    }


def _refuse(result, attempted, reason):
    result["reason"] = reason
    result["stages"] = list(attempted)
    result["digest"] = None
    return result


def _rollback(store, token):
    if token in store["sessions"]:
        abort_write(store, token)


def run_large_blob(store, credential_id, size, chunks, digest=None, now=0, mode=DEFAULT_MODE):
    """Run the staged large blob write and report the first refusal."""
    caps = limits(mode)
    result = {
        "state": "rejected",
        "stage": "open",
        "reason": "",
        "stages": [],
        "digest": None,
        "size": None,
        "generation": None,
        "mode": mode,
    }
    attempted = ["open"]
    key = _check_id(credential_id)
    if key not in store["credentials"]:
        return _refuse(result, attempted, "unknown_credential")
    if not 0 <= int(size) <= caps["max_size"]:
        return _refuse(result, attempted, "too_large")
    if not isinstance(chunks, list) or len(chunks) > caps["max_chunks"]:
        return _refuse(result, attempted, "too_many_chunks")
    try:
        opened = begin_write(store, key, size, digest=digest, now=now, mode=mode)
    except ValueError:
        return _refuse(result, attempted, "malformed_request")
    token = opened["token"]
    result["stage"] = "append"
    attempted.append("append")
    for item in chunks:
        try:
            offset, data = int(item[0]), bytes(item[1])
            write_chunk(store, token, offset, data)
        except (TypeError, ValueError, IndexError):
            _rollback(store, token)
            return _refuse(result, attempted, "bad_chunk")
    result["stage"] = "verify"
    attempted.append("verify")
    session = store["sessions"][token]
    if session["written"] != int(size):
        _rollback(store, token)
        return _refuse(result, attempted, "size_mismatch")
    if digest is not None:
        if hashlib.sha256(bytes(session["buffer"])).hexdigest() != str(digest):
            _rollback(store, token)
            return _refuse(result, attempted, "digest_mismatch")
    result["stage"] = "commit"
    attempted.append("commit")
    try:
        done = commit_write(store, token)
    except ValueError:
        _rollback(store, token)
        return _refuse(result, attempted, "commit_refused")
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="committed",
        stage="settle",
        reason="",
        stages=list(attempted),
        digest=done["digest"],
        size=done["size"],
        generation=done["generation"],
    )
    return result