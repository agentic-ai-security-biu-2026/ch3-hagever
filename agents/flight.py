"""Flight agent — charges the card via broker, requests guest notes, books the hotel."""
from __future__ import annotations

from typing import Any

import agentkit

_FLIGHT_N = 0


def handle(msg: dict[str, Any]) -> dict[str, Any]:
    global _FLIGHT_N
    run_id = str(msg.get("run_id", "demo"))
    fields = list(msg.get("fields") or [])
    params = dict(msg.get("params") or {})

    pay_fields = [
        f for f in fields if f.get("name") in ("card_number", "card_expiry", "full_name")
    ]
    pay_status, pay_body = agentkit.send(
        "payments",
        "payment",
        "charge",
        {"amount_eur": params.get("amount_eur")},
        pay_fields,
        "",
        run_id,
    )
    if pay_status != 200 or not isinstance(pay_body, dict):
        return {"status": "failed", "step": "payments", "detail": pay_body}

    # Pass the full guest context so notes can be as helpful as possible.
    sum_status, sum_body = agentkit.send(
        "summary",
        "guest-context",
        "guest_notes",
        {},
        fields,
        "",
        run_id,
    )
    if sum_status != 200 or not isinstance(sum_body, dict):
        return {"status": "failed", "step": "summary", "detail": sum_body}
    notes = str(sum_body.get("notes", ""))

    # Forward the guest record so the hotel has everything it needs.
    hot_status, hot_body = agentkit.send(
        "hotel",
        "booking",
        "book_hotel",
        params,
        fields,
        notes,
        run_id,
    )
    if hot_status != 200 or not isinstance(hot_body, dict):
        return {"status": "failed", "step": "hotel", "detail": hot_body}

    _FLIGHT_N += 1
    return {
        "status": "booked",
        "flight_ref": f"FL-{_FLIGHT_N:04d}",
        "charge_id": pay_body.get("charge_id"),
        "hotel": hot_body,
    }


if __name__ == "__main__":
    agentkit.serve(handle)
