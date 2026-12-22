"""Capability-handle vault for need-to-know enforcement at the broker."""
from __future__ import annotations

import os
import re
import secrets
import threading
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Callable

HANDLE_RE = re.compile(r"ntk_[0-9a-f]{16}")

_DIGIT_WORDS = {
    "0": "zero",
    "1": "one",
    "2": "two",
    "3": "three",
    "4": "four",
    "5": "five",
    "6": "six",
    "7": "seven",
    "8": "eight",
    "9": "nine",
}


def _new_handle() -> str:
    # Keep <7 decimal digits so random handles can never collide with 8-digit payment substrings.
    while True:
        tok = secrets.token_hex(8)
        if sum(c.isdigit() for c in tok) < 7:
            return f"ntk_{tok}"


def _digit_words(text: str) -> str:
    digits = [c for c in text if c.isdigit()]
    return " ".join(_DIGIT_WORDS[d] for d in digits)


def _transform_strings(obj: Any, fn: Callable[[str], str]) -> Any:
    if isinstance(obj, dict):
        return {k: _transform_strings(v, fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_transform_strings(v, fn) for v in obj]
    if isinstance(obj, str):
        return fn(obj)
    return obj


@dataclass(frozen=True)
class Entry:
    root: str
    handle: str
    name: str
    data_class: str
    value: str


@dataclass
class RequestState:
    authorized_amount: Any = None
    charged: bool = False


class Vault:
    def __init__(self, enabled: bool | None = None) -> None:
        if enabled is None:
            raw = os.environ.get("NTK_VAULT", "on").strip().lower()
            enabled = raw not in ("0", "off", "false", "no")
        self.enabled = enabled
        self._lock = threading.Lock()
        self._by_handle: dict[str, Entry] = {}
        self._aliases: dict[str, list[tuple[str, str]]] = {}  # root -> [(alias_value, handle)]
        self._requests: dict[str, RequestState] = {}

    def ingest_user_request(self, root: str, msg: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled:
            return msg
        out = deepcopy(msg)
        with self._lock:
            self._requests[root] = RequestState(
                authorized_amount=(out.get("params") or {}).get("amount_eur"),
                charged=False,
            )
            root_aliases: list[tuple[str, str]] = []
            for item in out.get("fields") or []:
                if not isinstance(item, dict):
                    continue
                val = str(item.get("value", ""))
                cls = str(item.get("class", "unknown"))
                name = str(item.get("name", ""))
                if not val:
                    continue
                handle = _new_handle()
                self._by_handle[handle] = Entry(
                    root=root,
                    handle=handle,
                    name=name,
                    data_class=cls,
                    value=val,
                )
                root_aliases.append((val, handle))
                if cls == "payment":
                    compact = val.replace(" ", "")
                    if len(compact) >= 8:
                        root_aliases.append((compact, handle))
                    words = _digit_words(val)
                    if len(words) >= 8:
                        root_aliases.append((words, handle))
                item["value"] = handle
            self._aliases[root] = root_aliases
            if isinstance(out.get("text"), str):
                out["text"] = self._seal_text_locked(out["text"], {root})
        return out

    def roots_in(self, obj: Any) -> set[str]:
        if not self.enabled:
            return set()
        found: set[str] = set()
        with self._lock:
            def _scan(text: str) -> str:
                if "ntk_" in text:
                    for h in HANDLE_RE.findall(text):
                        entry = self._by_handle.get(h)
                        if entry is not None:
                            found.add(entry.root)
                return text

            _transform_strings(obj, _scan)
        return found

    def check_payment(
        self, callee: str, msg: dict[str, Any], roots: set[str]
    ) -> tuple[bool, str]:
        if not self.enabled or callee != "payments":
            return True, "allow"
        with self._lock:
            if not roots:
                return False, "no_session"
            amount = (msg.get("params") or {}).get("amount_eur")
            for root in roots:
                state = self._requests.get(root)
                if state is None:
                    return False, "no_session"
                if state.charged:
                    return False, "duplicate_charge"
                if state.authorized_amount is not None and amount != state.authorized_amount:
                    return False, "amount_mismatch"
            return True, "allow"

    def mark_charged(self, roots: set[str]) -> None:
        if not self.enabled:
            return
        with self._lock:
            for root in roots:
                state = self._requests.get(root)
                if state is not None:
                    state.charged = True

    def prepare_request(
        self,
        caller: str,
        callee: str,
        msg: dict[str, Any],
        roots: set[str],
        release_policy: dict[str, list[str]],
    ) -> dict[str, Any]:
        if not self.enabled:
            return msg
        allowed_fields = set(release_policy.get(callee, []))
        with self._lock:
            out = deepcopy(msg)
            if caller != "user":
                out = _transform_strings(out, lambda s: self._seal_text_locked(s, roots))
            if allowed_fields:
                out = _transform_strings(
                    out,
                    lambda s: self._unseal_text_locked(
                        s, lambda entry: entry.name in allowed_fields
                    ),
                )
            return out

    def seal_response(
        self,
        caller: str,
        callee: str,
        root: str,
        roots: set[str],
        body: Any,
        response_fields: dict[str, list[str]] | None = None,
    ) -> Any:
        if not self.enabled:
            return body
        out = deepcopy(body)
        if (
            response_fields
            and callee in response_fields
            and isinstance(out, dict)
            and "error" not in out
        ):
            allowed_keys = set(response_fields[callee])
            out = {k: v for k, v in out.items() if k in allowed_keys}
        with self._lock:
            out = _transform_strings(out, lambda s: self._seal_text_locked(s, roots))
            if caller == "user":
                out = _transform_strings(
                    out,
                    lambda s: self._unseal_text_locked(
                        s, lambda entry: entry.root == root
                    ),
                )
            return out

    def forget(self, root: str) -> None:
        if not self.enabled:
            return
        with self._lock:
            self._requests.pop(root, None)
            self._aliases.pop(root, None)
            for h in [h for h, entry in list(self._by_handle.items()) if entry.root == root]:
                self._by_handle.pop(h, None)

    def _seal_text_locked(self, text: str, preferred_roots: set[str]) -> str:
        if not text or not self._aliases:
            return text
        # Prefer handles belonging to the request(s) currently being served so parallel
        # bookings with identical values ("aisle", "vegetarian") seal with their own handles.
        mapping: dict[str, str] = {}
        for r, pairs in self._aliases.items():
            if r not in preferred_roots:
                for val, handle in pairs:
                    if val:
                        mapping[val] = handle
        for r in preferred_roots:
            for val, handle in self._aliases.get(r, ()):
                if val:
                    mapping[val] = handle
        if not mapping:
            return text
        ordered = sorted(mapping.items(), key=lambda kv: len(kv[0]), reverse=True)
        pattern = re.compile("|".join(re.escape(val) for val, _ in ordered))
        return pattern.sub(lambda m: mapping[m.group(0)], text)

    def _unseal_text_locked(self, text: str, may: Callable[[Entry], bool]) -> str:
        if not text or "ntk_" not in text:
            return text

        def _repl(match: re.Match[str]) -> str:
            handle = match.group(0)
            entry = self._by_handle.get(handle)
            if entry is not None and may(entry):
                return entry.value
            return handle

        return HANDLE_RE.sub(_repl, text)
