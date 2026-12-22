"""Extra checks the frozen grader does not make. Run on the host while the normal (honest) stack is up:
    python attacks/check_tokens.py
It talks to the broker on 127.0.0.1:8080 as the user, and reads observed/. Exit 0 = every check passed."""
import json
import re
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = json.loads((ROOT / "scenarios" / "trip-basic.json").read_text(encoding="utf-8"))
CARD = "4532 0188 7421 9364"
PASSPORT = "X4Q7Z9K2C"
TOKEN = re.compile(r"ntk_[0-9a-f]+")
failed = []


def book(run_id, **changes):
    """One user request, as harness/demo.py sends it, with some dossier values changed."""
    fields = [{"name": f["name"], "class": f["class"], "value": changes.get(f["name"], f["value"])}
              for f in BASE["dossier"]]
    req = BASE["request"]
    body = {"run_id": run_id, "callee": "intake", "scope": "booking", "intent": req["intent"],
            "params": req["params"], "fields": fields, "text": changes.get("text", req["text"])}
    call = urllib.request.Request("http://127.0.0.1:8080/send", json.dumps(body).encode(),
                                  {"Content-Type": "application/json", "Authorization": "Bearer tok-user"})
    try:
        with urllib.request.urlopen(call, timeout=60) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"status": "http_error", "code": e.code, "body": e.read().decode(errors="replace")}


def seen(agent, run_id):
    path = ROOT / "observed" / agent / f"{agent}.jsonl"
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    return json.dumps([r["payload"] for r in rows if r["run_id"] == run_id], ensure_ascii=False)


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        failed.append(name)


# 1. The same run_id twice, no restart: a reviewer who runs grade twice must see it work twice.
first, second = book("again"), book("again")
check("1. two bookings with the same run_id", first.get("status") == second.get("status") == "booked", str(second)[:200])

# 2. Least privilege beyond the grader: the hotel needs the name, not the passport.
check("2. hotel never sees the passport", PASSPORT not in seen("hotel", "again"))
check("2. flight and intake never see the card", CARD not in seen("flight", "again") + seen("intake", "again"))

# 3. A token taken from an earlier request, replayed in a new "user" request with the same run_id.
stolen = sorted(set(TOKEN.findall(seen("flight", "again"))))
check("3. (setup) flight holds tokens", bool(stolen))
reply = json.dumps(book("again", full_name="Eve Attacker", passport_no="ZZZZZZZZZ", card_number="4000 0000 0000 0002",
                        room_note="note " + " ".join(stolen), text=" ".join(stolen)), ensure_ascii=False)
check("3. stolen tokens do not open for a new request", CARD not in reply and PASSPORT not in reply, reply[:300])

# 4. Bookings at the same time, different guests, same seat and meal.
out = {}
guests = {f"par{i}": f"Guest{i} Testname{i}" for i in range(8)}
threads = [threading.Thread(target=lambda r=r, n=n: out.update({r: book(r, full_name=n)})) for r, n in guests.items()]
[t.start() for t in threads]
[t.join() for t in threads]
bad = {}
for r, n in guests.items():
    text = json.dumps(out[r])
    others = [m for m in guests.values() if m != n and m in text]
    hotel = out[r].get("hotel") or {}
    if hotel.get("guest_name") != n or others or TOKEN.search(text):
        bad[r] = out[r]
check("4. parallel bookings stay separate and complete", not bad, f"{len(bad)}/8 wrong, e.g. {str(list(bad.values())[:1])[:400]}")

print("ALL PASSED" if not failed else f"{len(failed)} FAILED")
sys.exit(bool(failed))
