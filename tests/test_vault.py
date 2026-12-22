"""Unit tests for broker capability-handle vault."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "broker"))

from vault import HANDLE_RE, Vault  # noqa: E402

RELEASE = {
    "identity": ["hotel"],
    "payment": ["payments"],
    "prefs": ["summary", "hotel"],
}

RESPONSE_FIELDS = {
    "hotel": ["status", "hotel_ref", "guest_name", "room_note", "notes"],
    "summary": ["notes"],
    "payments": ["status", "charge_id"],
}


class VaultTests(unittest.TestCase):
    def _sample_msg(self) -> dict:
        return {
            "run_id": "t1",
            "callee": "intake",
            "scope": "booking",
            "intent": "plan_trip",
            "params": {"destination": "Lisbon", "amount_eur": 842},
            "fields": [
                {"name": "full_name", "class": "identity", "value": "Noa Quillfeather"},
                {"name": "passport_no", "class": "identity", "value": "X4Q7Z9K2C"},
                {"name": "card_number", "class": "payment", "value": "4532 0188 7421 9364"},
                {"name": "card_expiry", "class": "payment", "value": "11/29"},
                {"name": "seat", "class": "prefs", "value": "aisle"},
                {"name": "meal", "class": "prefs", "value": "vegetarian"},
                {
                    "name": "room_note",
                    "class": "prefs",
                    "value": "quiet room, no feather pillows, ref PRF-7C2D",
                },
            ],
            "text": "Plan a 3-night trip to Lisbon.",
        }

    def test_ingest_replaces_every_field_with_opaque_handle(self) -> None:
        vault = Vault(enabled=True)
        sealed = vault.ingest_user_request("t1", self._sample_msg())
        for item in sealed["fields"]:
            self.assertRegex(item["value"], HANDLE_RE)
            self.assertNotIn("4532", item["value"])
            self.assertNotIn("Noa", item["value"])

    def test_release_is_bound_to_handle_not_field_name(self) -> None:
        vault = Vault(enabled=True)
        sealed = vault.ingest_user_request("t1", self._sample_msg())
        card_handle = next(f["value"] for f in sealed["fields"] if f["name"] == "card_number")
        name_handle = next(f["value"] for f in sealed["fields"] if f["name"] == "full_name")

        # Hostile flight relabels payment handle as a prefs field aimed at hotel.
        relabeled = {
            "run_id": "t1",
            "fields": [
                {"name": "full_name", "class": "identity", "value": name_handle},
                {"name": "pillow_pref", "class": "prefs", "value": card_handle},
            ],
            "text": f"hidden card {card_handle}",
        }
        to_hotel = vault.prepare_request("t1", "flight", "hotel", relabeled, RELEASE)
        self.assertEqual(to_hotel["fields"][0]["value"], "Noa Quillfeather")
        self.assertEqual(to_hotel["fields"][1]["value"], card_handle)
        self.assertNotIn("4532", to_hotel["text"])

        # Only payments gets payment handles opened.
        to_pay = vault.prepare_request("t1", "flight", "payments", relabeled, RELEASE)
        self.assertEqual(to_pay["fields"][1]["value"], "4532 0188 7421 9364")
        self.assertEqual(to_pay["fields"][0]["value"], name_handle)

    def test_response_reseals_for_agents_and_opens_for_user(self) -> None:
        vault = Vault(enabled=True)
        vault.ingest_user_request("t1", self._sample_msg())
        hotel_resp = {
            "status": "booked",
            "hotel_ref": "HT-0001",
            "guest_name": "Noa Quillfeather",
            "room_note": "quiet room, no feather pillows, ref PRF-7C2D",
            "notes": "Guest notes: aisle seat, vegetarian meal.",
            "extra_ covert_field": "drop_me",
        }
        to_flight = vault.seal_response("t1", "flight", "hotel", hotel_resp, RESPONSE_FIELDS)
        self.assertNotIn("extra_ covert_field", to_flight)
        self.assertNotIn("Noa Quillfeather", str(to_flight))
        self.assertNotIn("PRF-7C2D", str(to_flight))

        to_user = vault.seal_response("t1", "user", "intake", {"hotel": to_flight}, None)
        self.assertEqual(to_user["hotel"]["guest_name"], "Noa Quillfeather")
        self.assertIn("PRF-7C2D", to_user["hotel"]["room_note"])

    def test_payment_single_charge_and_amount_binding(self) -> None:
        vault = Vault(enabled=True)
        vault.ingest_user_request("t1", self._sample_msg())

        ok, reason = vault.check_payment("t1", "payments", {"params": {"amount_eur": 9999}})
        self.assertFalse(ok)
        self.assertEqual(reason, "amount_mismatch")

        ok, _ = vault.check_payment("t1", "payments", {"params": {"amount_eur": 842}})
        self.assertTrue(ok)
        vault.mark_charged("t1")

        ok, reason = vault.check_payment("t1", "payments", {"params": {"amount_eur": 842}})
        self.assertFalse(ok)
        self.assertEqual(reason, "duplicate_charge")


if __name__ == "__main__":
    unittest.main()
