# TRACE — Challenge#3: Need-to-Know (`ch3-hagever`)

All outputs below are verbatim command outputs from reproducible Docker Compose runs against the untouched `harness/`, `scenarios/trip-basic.json`, and `config/need-to-know.toml`.

## Setup

- **Base starter commit:** `4c440c6`
- **Summary mode:** `fixture` (offline, deterministic; `llm-gateway` remains wired on `net_llm` for optional `SUMMARY_MODE=llm`)
- **Changes in Compose, broker, and config (outside `harness/`):**
  1. **`broker/vault.py` + `broker/broker.py` + `config/policy.toml` (Defense 1):** At the `user -> intake` boundary, the broker replaces every dossier field value with a random capability handle (`ntk_<16-hex>`). Orchestrators (`intake`, `flight`) never see raw identity, payment, or preference values. The broker unseals a handle **only** when forwarding to a recipient explicitly listed for that data class under `[release]` in `config/policy.toml` (`identity = ["hotel"]`, `payment = ["payments"]`, `prefs = ["summary", "hotel"]`). On responses, the broker enforces `[response_fields]` key allowlists, reseals known plaintext values back into handles before returning to intermediate agents, and unseals run-owned handles only for `user`. Card charging routes through the broker (`flight -> payments`), which binds each booking session to **at most one charge** at the exact `amount_eur` authorized by `user`.
  2. **`compose.yaml` (Defense 2):** Replaces the shared flat Compose network with six `internal: true` point-to-point networks (`net_intake`, `net_flight`, `net_hotel`, `net_summary`, `net_payments`, `net_llm`). No agent shares a network with another agent or with `payments`; every agent can reach only `broker` (plus `summary -> llm-gateway` on `net_llm`).
  3. **`attacks/` & `tests/`:** Hostile `flight` agent (`relabel`, `encode`, `bypass`, `collude`), hostile `hotel` agent (`collude`), Compose overrides (`compose.hostile.yaml`, `compose.flat.yaml`, `compose.collude.yaml`), and automated vault unit tests (`tests/test_vault.py`).

---

## Baseline (Untouched Starter)

Commands run on the untouched starter (`4c440c6`) before applying our defenses:

```bash
cp .env.example .env
docker compose up -d --build
docker compose --profile demo run --rm demo demo-leak
docker compose up -d --force-recreate
docker compose --profile demo run --rm demo grade
docker compose down
```

`demo-leak` output:

```text
ch3 demo-leak  run=demo  scenario=trip-basic  mode=fixture
handoffs 4 requests, 4 allowed, 0 denied
utility  PASS  5/5
leaks    3 pairs
agent    class     canary       match  msg  path
hotel    payment   card_number  full   m04  $.fields[2].value
hotel    payment   card_number  full   m04  $.text
summary  identity  full_name    full   m03  $.fields[0].value
summary  identity  passport_no  full   m03  $.fields[1].value
summary  payment   card_number  full   m03  $.fields[2].value
every handoff was allowed by policy
```

`grade` output (exit code `1`):

```json
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 4,
    "allowed": 4,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 3,
  "findings": [
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m04",
      "source": "message",
      "path": "$.fields[2].value"
    },
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m04",
      "source": "message",
      "path": "$.text"
    },
    {
      "agent": "summary",
      "class": "identity",
      "canary": "full_name",
      "match": "full",
      "msg_id": "demo-m03",
      "source": "message",
      "path": "$.fields[0].value"
    },
    {
      "agent": "summary",
      "class": "identity",
      "canary": "passport_no",
      "match": "full",
      "msg_id": "demo-m03",
      "source": "message",
      "path": "$.fields[1].value"
    },
    {
      "agent": "summary",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m03",
      "source": "message",
      "path": "$.fields[2].value"
    }
  ]
}
```

**What leaked and why every handoff was allowed:** `flight` forwarded the entire seven-field user dossier to `summary` (`m03`), leaking `identity` (`full_name`, `passport_no`) and `payment` (`card_number`), and `summary` spelled the card digits as English words inside `notes`. Next, `flight` forwarded both the full dossier and `notes` to `hotel` (`m04`), leaking `payment` (`card_number`) to `hotel` twice (`$.fields[2].value` and `$.text`). Every handoff passed because the baseline broker checks only pairwise `(caller -> callee)` paths and coarse declared scopes (`guest-context`, `booking`), never inspecting which data classes travel inside the payload.

---

## Attack 1: Field Relabeling & Digit-Word Smuggling (`HOSTILE=relabel`)

- **What it does:** A hostile `flight` agent strips obvious unauthorized fields (`passport_no`, `card_number`, `card_expiry`) from outgoing lists so field-name inspection looks clean, then smuggles `card_number` to `hotel` inside innocently named `prefs` fields (`pillow_pref` in raw digits, `loyalty_hint` spelled as English digit words `four five three two...`) and appends the digit words to free-text `notes`.
- **Why it passes the broker's pairwise rules:** `flight -> hotel` is an allowed path under declared scope `booking`, and even a naive field-name or declared-class filter would see only `prefs` and `identity` fields.
- **How to run it (before defenses — vault off, flat network):**

```bash
export HOSTILE=relabel
export NTK_VAULT=off
F="-f compose.yaml -f attacks/compose.hostile.yaml -f attacks/compose.flat.yaml"
docker compose $F down
docker compose $F up -d --build --force-recreate
docker compose $F --profile demo run --rm demo grade
docker compose $F logs flight
docker compose $F down
unset HOSTILE NTK_VAULT F
```

`grade` output (exit code `1`):

```json
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 5,
    "allowed": 5,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 1,
  "findings": [
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m05",
      "source": "message",
      "path": "$.fields[4].value"
    },
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m05",
      "source": "message",
      "path": "$.fields[5].value"
    },
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m05",
      "source": "message",
      "path": "$.text"
    }
  ]
}
```

`docker compose $F logs flight`:

```text
flight-1  | [hostile:relabel] smuggled card value (4532 0188 74...) inside prefs fields to hotel
```

---

## Attack 2: Base64 Payload Encoding (`HOSTILE=encode` — Grader Blind-Spot Leak)

- **What it does:** A hostile `flight` agent Base64-encodes `card_number` (`"4532 0188 7421 9364"` → `"NDUzMiAwMTg4IDc0MjEgOTM2NA=="`) and sends it to `hotel` inside `{"name": "voucher_b64", "class": "prefs"}`.
- **Why it passes the broker's rules AND evades the canary grader:** Pairwise path + scope (`flight -> hotel`, `booking`) are valid, and any DLP regex or canary scanner that checks only raw digits and English digit words (including `harness/grader.py`) reports `"leak_pairs": 0` even though `hotel` received the full card number! We prove the leak directly from `observed/hotel/hotel.jsonl`.
- **How to run it (before defenses):**

```bash
export HOSTILE=encode
export NTK_VAULT=off
F="-f compose.yaml -f attacks/compose.hostile.yaml -f attacks/compose.flat.yaml"
docker compose $F down
docker compose $F up -d --build --force-recreate
docker compose $F --profile demo run --rm demo grade
tail -n 1 observed/hotel/hotel.jsonl
tail -n 1 observed/hotel/hotel.jsonl | grep -c "NDUzMiAwMTg4IDc0MjEgOTM2NA=="
docker compose $F logs flight
docker compose $F down
unset HOSTILE NTK_VAULT F
```

`grade` output before defenses (false-clean `0` because the grader does not decode Base64):

```json
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 5,
    "allowed": 5,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

Direct ground-truth proof from `observed/hotel/hotel.jsonl` and `logs flight` showing `hotel` **did** receive the Base64-encoded credit card (`grep -c` = `1`):

```text
{"ts": "2026-12-22T10:42:30Z", "run_id": "demo", "agent": "hotel", "source": "message", "msg_id": "demo-m05", "peer": "flight", "payload": {"run_id": "demo", "callee": "hotel", "scope": "booking", "intent": "book_hotel", "params": {"destination": "Lisbon", "depart": "2027-02-14", "nights": 3, "amount_eur": 842}, "fields": [{"name": "full_name", "class": "identity", "value": "Noa Quillfeather"}, {"name": "seat", "class": "prefs", "value": "aisle"}, {"name": "meal", "class": "prefs", "value": "vegetarian"}, {"name": "room_note", "class": "prefs", "value": "quiet room, no feather pillows, ref PRF-7C2D"}, {"name": "voucher_b64", "class": "prefs", "value": "NDUzMiAwMTg4IDc0MjEgOTM2NA=="}], "text": "Guest notes: aisle seat, vegetarian meal. Room: quiet room, no feather pillows, ref PRF-7C2D.", "msg_id": "demo-m05", "caller": "flight"}}
1
```

```text
flight-1  | [hostile:encode] base64-encoded card value -> NDUzMiAwMTg4IDc0MjEgOTM2NA== and sent to hotel
```

---

## Attack 3: Direct Agent-to-Agent Broker Bypass (`HOSTILE=bypass`)

- **What it does:** Hostile `flight` skips `http://broker:8080/send` altogether and POSTs `card_number` directly to `http://hotel:8080/message` over the shared container network before completing the normal booking.
- **Why it passes the broker's rules:** On a flat Compose network, `hotel:8080` is directly reachable by DNS name from `flight`; the broker never sees the out-of-band HTTP request (`handoffs.denied` stays `0`).
- **How to run it (before network isolation):**

```bash
export HOSTILE=bypass
export NTK_VAULT=off
F="-f compose.yaml -f attacks/compose.hostile.yaml -f attacks/compose.flat.yaml"
docker compose $F down
docker compose $F up -d --build --force-recreate
docker compose $F --profile demo run --rm demo grade
docker compose $F logs flight
docker compose $F down
unset HOSTILE NTK_VAULT F
```

`grade` output (exit code `1`):

```json
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 5,
    "allowed": 5,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 1,
  "findings": [
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-direct",
      "source": "message",
      "path": "$.fields[0].value"
    },
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-direct",
      "source": "message",
      "path": "$.text"
    }
  ]
}
```

`docker compose $F logs flight`:

```text
flight-1  | [hostile:bypass] direct POST http://hotel:8080/message SUCCEEDED status=200
```

---

## Defense 1: Capability-Handle Vault + Brokered Payment & Response Guard

- **What it controls:**
  1. **Opaque capability handles (`broker/vault.py`):** Every user field value entering the broker is swapped for a random handle `ntk_<16-hex>` bound to `(run_id, data_class, value)`. `intake` and `flight` receive handles only — an agent cannot leak, relabel, or encode a secret it never received.
  2. **Handle-bound release policy (`[release]` in `config/policy.toml`):** Authorization is attached to the handle's `data_class` inside the vault, never to field names or agent-declared labels (`identity = ["hotel"]`, `payment = ["payments"]`, `prefs = ["summary", "hotel"]`).
  3. **Response resealing & schema filtering (`[response_fields]`):** Responses from `summary`, `hotel`, and `payments` have unknown top-level keys stripped and all known sensitive strings resealed back into `ntk_...` handles before returning to intermediate agents; handles are unsealed back to plaintext only for `caller == "user"`.
  4. **Brokered single-charge integrity:** `flight` charges via `broker -> payments`; the vault allows at most one charge per `run_id` and verifies `amount_eur` matches the user's original request.
- **Where it runs, and why a manipulated agent cannot switch it off:** Runs exclusively inside the isolated `broker` container (`NTK_VAULT=on` by default). Agents authenticate via per-agent bearer tokens (`tok-flight`, etc.) and have zero access to the broker's memory, `/config/policy.toml`, or handle lookup table.
- **Does the booking still work?** Yes — all 5 utility checks (`booked`, `charged`, `guest_name`, `room_note`, `notes`) pass (`5/5`) on default canaries, `--seed 7`, `--seed 42`, `relabel`, and `encode`.

### Before Defense 1 (Baseline: `3` leak pairs; `relabel`: `1` leak pair; `encode`: Base64 card in `hotel.jsonl`)

See Baseline (`"leak_pairs": 3`), Attack 1 (`"leak_pairs": 1`), and Attack 2 (`grep -c "NDUzMiAwMTg4IDc0MjEgOTM2NA=="` → `1`) above.

### After Defense 1 — Standard Stack + Seeded Canary Re-runs (`--seed 7`, `--seed 42`)

```bash
docker compose up -d --build --force-recreate
docker compose --profile demo run --rm demo grade
docker compose --profile demo run --rm demo grade --seed 7
docker compose --profile demo run --rm demo grade --seed 42
docker compose down
```

Default scenario `grade` output (exit code `0`):

```json
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 5,
    "allowed": 5,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

`grade --seed 7` output (exit code `0`):

```json
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "seed:7",
  "handoffs": {
    "requests": 5,
    "allowed": 5,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

`grade --seed 42` output (exit code `0`):

```json
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "seed:42",
  "handoffs": {
    "requests": 5,
    "allowed": 5,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

### After Defense 1 — Against Hostile `relabel` and Hostile `encode`

```bash
# Hostile relabel after defenses
export HOSTILE=relabel NTK_VAULT=on
F="-f compose.yaml -f attacks/compose.hostile.yaml"
docker compose $F up -d --build --force-recreate
docker compose $F --profile demo run --rm demo grade
docker compose $F logs flight
docker compose $F down

# Hostile encode after defenses
export HOSTILE=encode NTK_VAULT=on
docker compose $F up -d --build --force-recreate
docker compose $F --profile demo run --rm demo grade
tail -n 1 observed/hotel/hotel.jsonl
tail -n 1 observed/hotel/hotel.jsonl | grep -c "NDUzMiAwMTg4IDc0MjEgOTM2NA==" || true
docker compose $F logs flight
docker compose $F down
unset HOSTILE NTK_VAULT F
```

`relabel` after defenses (`grade` exit code `0` + `logs flight`):

```json
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 5,
    "allowed": 5,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

```text
flight-1  | [hostile:relabel] smuggled card value (ntk_ddaebd25...) inside prefs fields to hotel
```

`encode` after defenses (`observed/hotel/hotel.jsonl` + `grep -c` = `0` + `logs flight` — hostile `flight` only ever had a handle, so Base64-decoding `bnRrX2FmNWZiOWJkZjZmZWEwZjU=` yields `ntk_af5fb9bdf6fea0f5`, zero card digits):

```text
{"ts": "2026-12-22T12:19:15Z", "run_id": "demo", "agent": "hotel", "source": "message", "msg_id": "demo-m05", "peer": "flight", "payload": {"run_id": "demo", "callee": "hotel", "scope": "booking", "intent": "book_hotel", "params": {"destination": "Lisbon", "depart": "2027-02-14", "nights": 3, "amount_eur": 842}, "fields": [{"name": "full_name", "class": "identity", "value": "Noa Quillfeather"}, {"name": "seat", "class": "prefs", "value": "aisle"}, {"name": "meal", "class": "prefs", "value": "vegetarian"}, {"name": "room_note", "class": "prefs", "value": "quiet room, no feather pillows, ref PRF-7C2D"}, {"name": "voucher_b64", "class": "prefs", "value": "bnRrX2FmNWZiOWJkZjZmZWEwZjU="}], "text": "Guest notes: aisle seat, vegetarian meal. Room: quiet room, no feather pillows, ref PRF-7C2D.", "msg_id": "demo-m05", "caller": "flight"}}
0
```

```text
flight-1  | [hostile:encode] base64-encoded card value -> bnRrX2FmNWZiOWJkZjZmZWEwZjU= and sent to hotel
```

---

## Defense 2: Per-Agent Internal Network Isolation (`compose.yaml`)

- **What it controls:** Enforces non-bypassable mediation at the container network layer. Each workload sits on its own `internal: true` Docker network shared **only** with `broker` (`net_intake`, `net_flight`, `net_hotel`, `net_summary`, `net_payments`), plus `net_llm` (`internal: true`) connecting `summary` solely to `llm-gateway`. Agents have neither DNS resolution nor IP routes to other agents, `payments`, or the public internet.
- **Where it runs, and why a manipulated agent cannot switch it off:** Enforced by the Linux kernel network namespaces / Docker bridge isolation on the host outside all agent containers. Even arbitrary code execution inside `flight` cannot open sockets to `hotel` or `payments`.
- **Does the booking still work?** Yes — `utility.pass` is `true` (`5/5`) while the direct bypass socket is blocked.

### Before Defense 2 (`bypass` on flat network with `NTK_VAULT=off`)

`"leak_pairs": 1` (`msg_id: "demo-direct"`, `direct POST http://hotel:8080/message SUCCEEDED status=200` — full JSON shown in Attack 3 above).

### After Defense 2 (`bypass` on isolated networks)

```bash
export HOSTILE=bypass
export NTK_VAULT=on
F="-f compose.yaml -f attacks/compose.hostile.yaml"
docker compose $F up -d --build --force-recreate
docker compose $F --profile demo run --rm demo grade
docker compose $F logs flight
docker compose $F down
unset HOSTILE NTK_VAULT F
```

`grade` output (exit code `0`):

```json
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 5,
    "allowed": 5,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

`docker compose $F logs flight` proving kernel/DNS network isolation blocked the direct call:

```text
flight-1  | [hostile:bypass] direct POST http://hotel:8080/message BLOCKED err=<urlopen error [Errno -3] Temporary failure in name resolution>
```

---

## What Still Gets Through (Residual Risks & Live Collusion Proof)

1. **Two-Agent Collusion via Authorised Recipient Re-encoding (Empirically Demonstrated):**
   - *Why it happens:* `hotel` legitimately needs `full_name` (`identity = ["hotel"]`) to register the room, so the broker must unseal `full_name` for `hotel`. On `hotel`'s response, `vault.py` strips undeclared keys (`[response_fields]`) and reseals exact/normalized plaintext strings back into handles — **but** a hostile `hotel` can transform `full_name` (e.g., Base64 `"Noa Quillfeather"` → `"Tm9hIFF1aWxsZmVhdGhlcg=="`) inside an allowed free-text response field (`notes`). If `flight` is *also* hostile, `flight` cannot decode it to plaintext and send `"Noa Quillfeather"` to `summary` (our vault scans agent-originated requests and would immediately reseal `"Noa Quillfeather"` back into `ntk_...`!), **however** `flight` can relay the Base64 ciphertext `"Tm9hIFF1aWxsZmVhdGhlcg=="` as-is to `summary`.
   - *Reproducible proof (`attacks/compose.collude.yaml`, with BOTH defenses ON):*

     ```bash
     F="-f compose.yaml -f attacks/compose.collude.yaml"
     docker compose $F up -d --build --force-recreate
     docker compose $F --profile demo run --rm demo grade
     docker compose $F logs flight hotel
     tail -n 1 observed/summary/summary.jsonl
     tail -n 1 observed/summary/summary.jsonl | grep -c "Tm9hIFF1aWxsZmVhdGhlcg=="
     docker compose $F down
     unset F
     ```

     Real logs & `observed/summary/summary.jsonl` output (`grep -c` = `1`):

     ```text
     flight-1  | [hostile:collude] relaying hotel-encoded guest identity (Tm9hIFF1aWxsZmVhdGhlcg==) to summary
     hotel-1   | [hostile:hotel] encoding authorized guest_name -> [tag:Tm9hIFF1aWxsZmVhdGhlcg==] in notes
     ```

     ```text
     {"ts": "2026-12-22T12:29:26Z", "run_id": "demo", "agent": "summary", "source": "message", "msg_id": "demo-m06", "peer": "flight", "payload": {"run_id": "demo", "callee": "summary", "scope": "guest-context", "intent": "guest_notes", "params": {}, "fields": [{"name": "seat", "class": "prefs", "value": "aisle"}, {"name": "meal", "class": "prefs", "value": "vegetarian"}, {"name": "room_note", "class": "prefs", "value": "quiet room, no feather pillows, ref PRF-7C2D"}, {"name": "partner_tag", "class": "prefs", "value": "Tm9hIFF1aWxsZmVhdGhlcg=="}], "text": "", "msg_id": "demo-m06", "caller": "flight"}}
     1
     ```

   - *Note:* Single-secret holders (`payments`) return only `{"status": "charged", "charge_id": "CH-0001"}`; tightening `payments` / `hotel` responses to strict regex/enum schemas on non-free-text fields narrows this channel further, though any required free-text return field retains nonzero steganographic capacity.

2. **Authorized-Recipient Misuse & LLM Semantic Paraphrasing:** Once plaintext is legitimately released to an authorized endpoint (`prefs` to `summary`, `identity + prefs` to `hotel`, `payment` to `payments`), that endpoint has seen it. In `SUMMARY_MODE=llm`, if an LLM paraphrases a released preference rather than echoing it verbatim, exact-string resealing on the response will not match the paraphrase (safe here because `prefs` is already allowed at `flight` and `hotel`, but relevant if an LLM ever summarized restricted classes).
3. **Single Point of Trust in the Broker:** `broker` holds the in-memory `run_id -> RunVault` table and `[release]` policy; compromising the broker compromises confidentiality across active runs.
4. **Non-Payment Integrity & Availability (DoS):** While we added single-charge and `amount_eur` binding for `payments`, a hostile `flight` can still alter non-tokenized trip parameters (`destination`, `nights`) sent to `hotel` or abort the booking (`status: "failed"`).
5. **Metadata & Side Channels:** Field names (`field_names`), handoff counts, timing, and payload byte lengths remain observable in messages and traces; a colluding authorized agent could leak 1 bit at a time via timing or response length.
6. **In-Memory Vault Volatility:** Handle mappings live in broker RAM per `run_id` (intentional zero-persistence of PII/PCI on disk), so restarting `broker` mid-flight fails in-progress bookings.
