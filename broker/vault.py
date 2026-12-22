"""Capability-handle vault for need-to-know enforcement at the broker."""
from __future__ import annotations

import os
import re
import secrets
import threading
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any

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


@dataclass
class Entry:
    handle: str
    data_class: str
    value: str
    name: str = ""


@dataclass
class RunVault:
    by_handle: dict[str, Entry] = field(default_factory=dict)
    by_value: dict[str, str] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)
    authorized_amount: Any = None
    charged: bool = False

    def register(self, value: str, data_class: str, name: str = "") -> str:
        if value in self.by_value:
            return self.by_value[value]
        handle = _new_handle()
        self.by_handle[handle] = Entry(
            handle=handle,
            data_class=data_class,
            value=value,
            name=name,
        )
        self.by_value[value] = handle
        self.aliases[value] = handle
        if data_class == "payment":
            compact = value.replace(" ", "")
            if len(compact) >= 8:
                self.aliases.setdefault(compact, handle)
            words = _digit_words(value)
            if len(words) >= 8:
                self.aliases.setdefault(words, handle)
        return handle

    def seal_text(self, text: str) -> str:
        if not text or not self.aliases:
            return text
        pairs = sorted(self.aliases.items(), key=lambda kv: len(kv[0]), reverse=True)
        pattern = re.compile("|".join(re.escape(val) for val, _ in pairs if val))
        return pattern.sub(lambda m: self.aliases[m.group(0)], text)

    def unseal_text(self, text: str, allowed_classes: set[str] | None) -> str:
        if not text or "ntk_" not in text:
            return text

        def _repl(match: re.Match[str]) -> str:
            handle = match.group(0)
            entry = self.by_handle.get(handle)
            if entry is None:
                return handle
            if allowed_classes is None or entry.data_class in allowed_classes:
                return entry.value
            return handle

        return HANDLE_RE.sub(_repl, text)


def _transform_strings(obj: Any, fn: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _transform_strings(v, fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_transform_strings(v, fn) for v in obj]
    if isinstance(obj, str):
        return fn(obj)
    return obj


class Vault:
    def __init__(self, enabled: bool | None = None) -> None:
        if enabled is None:
            raw = os.environ.get("NTK_VAULT", "on").strip().lower()
            enabled = raw not in ("0", "off", "false", "no")
        self.enabled = enabled
        self._lock = threading.Lock()
        self._runs: dict[str, RunVault] = {}

    def ingest_user_request(self, run_id: str, msg: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled:
            return msg
        out = deepcopy(msg)
        with self._lock:
            rv = RunVault(
                authorized_amount=(out.get("params") or {}).get("amount_eur"),
                charged=False,
            )
            for item in out.get("fields") or []:
                if not isinstance(item, dict):
                    continue
                val = str(item.get("value", ""))
                cls = str(item.get("class", "unknown"))
                name = str(item.get("name", ""))
                if val:
                    item["value"] = rv.register(val, cls, name)
            if isinstance(out.get("text"), str):
                out["text"] = rv.seal_text(out["text"])
            self._runs[run_id] = rv
        return out

    def check_payment(self, run_id: str, callee: str, msg: dict[str, Any]) -> tuple[bool, str]:
        if not self.enabled or callee != "payments":
            return True, "allow"
        with self._lock:
            rv = self._runs.get(run_id)
            if rv is None:
                return False, "no_session"
            if rv.charged:
                return False, "duplicate_charge"
            amount = (msg.get("params") or {}).get("amount_eur")
            if rv.authorized_amount is not None and amount != rv.authorized_amount:
                return False, "amount_mismatch"
            return True, "allow"

    def mark_charged(self, run_id: str) -> None:
        if not self.enabled:
            return
        with self._lock:
            rv = self._runs.get(run_id)
            if rv is not None:
                rv.charged = True

    def prepare_request(
        self,
        run_id: str,
        caller: str,
        callee: str,
        msg: dict[str, Any],
        release_policy: dict[str, list[str]],
    ) -> dict[str, Any]:
        if not self.enabled:
            return msg
        with self._lock:
            rv = self._runs.get(run_id)
            if rv is None:
                return msg
            out = deepcopy(msg)
            if caller != "user":
                out = _transform_strings(out, rv.seal_text)
            allowed_classes = {
                cls for cls, recipients in release_policy.items() if callee in recipients
            }
            if allowed_classes:
                out = _transform_strings(
                    out, lambda s: rv.unseal_text(s, allowed_classes)
                )
            return out

    def seal_response(
        self,
        run_id: str,
        caller: str,
        callee: str,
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
            rv = self._runs.get(run_id)
            if rv is None:
                return out
            if caller == "user":
                return _transform_strings(out, lambda s: rv.unseal_text(s, None))
            return _transform_strings(out, rv.seal_text)
