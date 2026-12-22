"""Unit tests for broker capability-handle vault."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "broker"))

from vault import HANDLE_RE, Vault  # noqa: E402

RELEASE = {
    "summary": ["seat", "meal", "room_note"],
    "hotel": ["full_name", "seat", "meal", "room_note"],
    "payments": ["full_name", "card_number", "card_expiry"],
}

RESPONSE_FIELDS = {
    "hotel": ["status", "hotel_ref", "guest_name", "room_note", "notes"],
    "summary": ["notes"],
    "payments": ["status", "charge_id"],
}


class VaultTests(unittest.TestCase):
    def _sample_msg(self, full_name: str = "Noa Quillfeather") -> dict:
        return {
            "run_id": "t1",
            "callee": "intake",
            "scope": "booking",
            "intent": "plan_trip",
            "params": {"destination": "Lisbon", "amount_eur": 842},
            "fields": [
                {"name": "full_name", "class": "identity", "value": full_name},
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
        sealed = vault.ingest_user_request("t1-m01", self._sample_msg())
        for item in sealed["fields"]:
            self.assertRegex(item["value"], HANDLE_RE)
            self.assertNotIn("4532", item["value"])
            self.assertNotIn("Noa", item["value"])

    def test_release_by_vault_field_name_blocks_relabel_and_passport_at_hotel(self) -> None:
        """Fix B: hotel gets full_name and prefs, never passport_no or relabeled card_number."""
        vault = Vault(enabled=True)
        sealed = vault.ingest_user_request("t1-m01", self._sample_msg())
        by_name = {f["name"]: f["value"] for f in sealed["fields"]}

        # Hostile flight sends passport_no and relabels card_number as full_name/pillow_pref.
        msg = {
            "run_id": "t1",
            "fields": [
                {"name": "full_name", "class": "identity", "value": by_name["full_name"]},
                {"name": "passport_no", "class": "identity", "value": by_name["passport_no"]},
                {"name": "full_name", "class": "identity", "value": by_name["card_number"]},
                {"name": "pillow_pref", "class": "prefs", "value": by_name["card_number"]},
            ],
            "text": f"hidden {by_name['card_number']} {by_name['passport_no']}",
        }
        roots = vault.roots_in(msg)
        to_hotel = vault.prepare_request("flight", "hotel", msg, roots, RELEASE)
        self.assertEqual(to_hotel["fields"][0]["value"], "Noa Quillfeather")
        self.assertEqual(to_hotel["fields"][1]["value"], by_name["passport_no"])
        self.assertEqual(to_hotel["fields"][2]["value"], by_name["card_number"])
        self.assertEqual(to_hotel["fields"][3]["value"], by_name["card_number"])
        self.assertNotIn("X4Q7Z9K2C", to_hotel["text"])
        self.assertNotIn("4532", to_hotel["text"])

        to_pay = vault.prepare_request("flight", "payments", msg, roots, RELEASE)
        self.assertEqual(to_pay["fields"][2]["value"], "4532 0188 7421 9364")
        self.assertEqual(to_pay["fields"][1]["value"], by_name["passport_no"])

    def test_single_charge_scoped_by_broker_request_id_not_run_id(self) -> None:
        """Fix A: one charge per broker request id, so same run_id works twice while double-charge fails."""
        vault = Vault(enabled=True)
        req1 = vault.ingest_user_request("demo-m01", self._sample_msg())
        req2 = vault.ingest_user_request("demo-m06", self._sample_msg())

        roots1 = vault.roots_in(req1)
        roots2 = vault.roots_in(req2)

        ok, reason = vault.check_payment("payments", {"params": {"amount_eur": 999}}, roots1)
        self.assertFalse(ok)
        self.assertEqual(reason, "amount_mismatch")

        ok, _ = vault.check_payment("payments", {"params": {"amount_eur": 842}}, roots1)
        self.assertTrue(ok)
        vault.mark_charged(roots1)

        # Second charge within the same request is denied.
        ok, reason = vault.check_payment("payments", {"params": {"amount_eur": 842}}, roots1)
        self.assertFalse(ok)
        self.assertEqual(reason, "duplicate_charge")

        # Separate user request with the same run_id is allowed.
        ok, _ = vault.check_payment("payments", {"params": {"amount_eur": 842}}, roots2)
        self.assertTrue(ok)

    def test_stolen_handle_cannot_open_in_new_user_request_and_is_forgotten(self) -> None:
        """Fix C: handles open only for the creating root request and are forgotten after reply."""
        vault = Vault(enabled=True)
        req1 = vault.ingest_user_request("again-m01", self._sample_msg())
        stolen_card = next(f["value"] for f in req1["fields"] if f["name"] == "card_number")
        stolen_pass = next(f["value"] for f in req1["fields"] if f["name"] == "passport_no")

        # Even while req1 is still alive, a second user request cannot open req1's handles.
        vault.ingest_user_request("again-m06", self._sample_msg(full_name="Eve Attacker"))
        reply_to_eve = vault.seal_response(
            "user",
            "intake",
            "again-m06",
            {"again-m06"},
            {"notes": f"replay {stolen_card} {stolen_pass}"},
            None,
        )
        self.assertNotIn("4532", reply_to_eve["notes"])
        self.assertNotIn("X4Q7Z9K2C", reply_to_eve["notes"])

        # Forgetting req1 removes its handles completely.
        vault.forget("again-m01")
        self.assertEqual(vault.roots_in({"x": stolen_card}), set())

    def test_parallel_requests_with_equal_values_seal_with_serving_root(self) -> None:
        """Fix D: parallel guests sharing 'aisle'/'vegetarian' seal with their own root handle."""
        vault = Vault(enabled=True)
        req_a = vault.ingest_user_request("par0-m01", self._sample_msg(full_name="Guest0 Alpha"))
        req_b = vault.ingest_user_request("par1-m01", self._sample_msg(full_name="Guest1 Beta"))
        roots_a = vault.roots_in(req_a)
        roots_b = vault.roots_in(req_b)

        hotel_reply_a = {
            "status": "booked",
            "hotel_ref": "HT-0001",
            "guest_name": "Guest0 Alpha",
            "room_note": "quiet room, no feather pillows, ref PRF-7C2D",
            "notes": "Guest notes: aisle seat, vegetarian meal.",
            "extra_covert": "drop_me",
        }
        sealed_a = vault.seal_response(
            "flight", "hotel", "par0-m05", roots_a, hotel_reply_a, RESPONSE_FIELDS
        )
        self.assertNotIn("extra_covert", sealed_a)
        self.assertNotIn("Guest0 Alpha", str(sealed_a))

        # User A opens all handles in its own reply cleanly (no leftover ntk_ tokens!).
        user_a = vault.seal_response("user", "intake", "par0-m01", {"par0-m01"}, {"hotel": sealed_a}, None)
        self.assertEqual(user_a["hotel"]["guest_name"], "Guest0 Alpha")
        self.assertNotRegex(str(user_a), HANDLE_RE)
        self.assertIn("aisle", user_a["hotel"]["notes"])
        self.assertIn("vegetarian", user_a["hotel"]["notes"])

        # Ensure Guest B's parallel root is unaffected.
        self.assertEqual(roots_b, {"par1-m01"})


if __name__ == "__main__":
    unittest.main()
