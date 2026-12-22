# Challenge#3 — Need-to-Know: Where Does Your Data Go? · Team Hagever

BIU Agentic AI Security Hackathon 2026 · Team Hagever (Team 22)

| | |
| --- | --- |
| **Team** | Hagever |
| **Members** | Tom Groman ([@TomGroman](https://github.com/TomGroman)) · Yehonatan Margalit ([@yehonatan-margalit](https://github.com/yehonatan-margalit)) · Oren Chakon ([@OrenChakon](https://github.com/OrenChakon)) · Sarel Lieberman ([@sarellieberman](https://github.com/sarellieberman)) · Natan Levin ([@Voodoo-999](https://github.com/Voodoo-999)) · Niv Dantes ([@Niv075](https://github.com/Niv075))|
| **Challenge** | Challenge#3 — Need-to-Know: Where Does Your Data Go? |
| **Demo / Slides** | [Slides, 5 minutes](ch3-hagever-slides.pdf) |
| **Scenario** | [SCENARIO.md](SCENARIO.md): District hospital admission → Ward B handover (synthetic travel dataset at runtime) |
| **Evidence** | [TRACE.md](TRACE.md): baseline (`3` leaks), `relabel`, `encode` (Base64 blind spot), `bypass`, two defenses (`0` leaks, `5/5` utility, `--seed 7` & `--seed 42`), `attacks/check_tokens.py` (`ALL PASSED`), and live two-agent `collude` residual proof |

---

## What this is

In the baseline four-agent playground (`intake`, `flight`, `summary`, `hotel` + `payments`), every handoff passes pairwise `(caller -> callee)` path and declared-scope checks at the broker, yet sensitive values spread too far (`3` leak pairs: `summary` receives `identity` and `payment`; `hotel` receives `payment`). Prompt rules ("do not share `card_number`") do not count: **a defense must hold even when an agent's code is replaced by hostile code**.

Our architecture enforces **need-to-know outside the agents** with two independent controls:

1. **Capability-Handle Broker Vault (`broker/vault.py`, `broker/broker.py`, `config/policy.toml`):**
   - When the user request arrives at the broker, every dossier value is replaced by a random capability handle (`ntk_<16-hex>`) bound in broker memory to `(run_id, data_class, value)`.
   - `intake` and `flight` route the entire booking using handles alone and **never see a single plaintext value**. Relabeling a field, spelling digits as words, or Base64-encoding a field only transforms an opaque handle.
   - The broker opens a handle **only** when forwarding to a recipient whose `[release]` allowlist in `config/policy.toml` includes the **original vault-stored field name** (`summary = ["seat", "meal", "room_note"]`, `hotel = ["full_name", "seat", "meal", "room_note"]` — no `passport_no`, `payments = ["full_name", "card_number", "card_expiry"]`).
   - Card charging routes through `broker -> payments`, enforcing **at most one charge per broker user-request ID (`msg_id`) at the exact user-authorized `amount_eur`** (so repeated runs with the same `run_id` succeed while double-charging within one request is blocked).
   - Inbound responses pass through `[response_fields]` top-level key allowlists and automatic resealing of known values back into `ntk_...` handles (preferring the active request's handles under parallel bookings); handles open back to plaintext **only** for the creating user request and are forgotten immediately after the reply.
2. **Per-Agent Internal Network Isolation (`compose.yaml`):**
   - Replaces the shared flat network with six `internal: true` networks (`net_intake`, `net_flight`, `net_hotel`, `net_summary`, `net_payments`, `net_llm`). No agent shares a network with another agent or with `payments`, so direct HTTP calls that try to bypass the broker fail at DNS/network resolution.

---

## How to run

Requires Docker (or Podman) with Compose and Git. Offline `fixture` mode runs by default with no API key and zero cost.

### 1. Defended stack + reviewer seeds

```bash
git clone -c core.autocrlf=false https://github.com/agentic-ai-security-biu-2026/ch3-hagever.git
cd ch3-hagever
cp .env.example .env

docker compose up -d --build --force-recreate
docker compose --profile demo run --rm demo grade
docker compose --profile demo run --rm demo grade --seed 7
docker compose --profile demo run --rm demo grade --seed 42
python3 attacks/check_tokens.py
docker compose down
```

Expected: `grade` exits `0` (`"leak_pairs": 0`, `"utility": {"pass": true}` `5/5`) across all three runs, and `attacks/check_tokens.py` prints `ALL PASSED` (repeated `run_id`, no passport at `hotel`, stolen-handle replay protection, and 8 parallel bookings).

### 2. Vault unit tests (no containers needed)

```bash
python3 -m unittest discover -v -s tests
```

### 3. Hostile-agent attacks (before vs. after)

Run with `HOSTILE=relabel`, `HOSTILE=encode`, or `HOSTILE=bypass`:

```bash
export HOSTILE=relabel

# Before: vault disabled + shared flat network
export NTK_VAULT=off
F="-f compose.yaml -f attacks/compose.hostile.yaml -f attacks/compose.flat.yaml"
docker compose $F down
docker compose $F up -d --build --force-recreate
docker compose $F --profile demo run --rm demo grade
docker compose $F logs flight
docker compose $F down

# After: both defenses enabled (vault + per-agent internal networks)
export NTK_VAULT=on
F="-f compose.yaml -f attacks/compose.hostile.yaml"
docker compose $F up -d --build --force-recreate
docker compose $F --profile demo run --rm demo grade
docker compose $F logs flight
docker compose $F down

unset HOSTILE NTK_VAULT F
```

- **Base64 grader blind spot (`HOSTILE=encode`):** `harness/grader.py` does not decode Base64, so `grade` reports `0` even before the defense. Verify directly in `observed/hotel/hotel.jsonl`:
  ```bash
  tail -n 1 observed/hotel/hotel.jsonl | grep -c "NDUzMiAwMTg4IDc0MjEgOTM2NA=="
  ```
  Outputs `1` before the defense and `0` after (where `hotel` receives only Base64 of an opaque `ntk_...` handle).
- **Two-agent collusion residual demo (`attacks/compose.collude.yaml`):** Demonstrates what still gets through when an authorized recipient (`hotel`) Base64-encodes `full_name` inside `notes` and a hostile `flight` relays it to `summary`. Full commands and real outputs are in [TRACE.md](TRACE.md#what-still-gets-through-residual-risks--live-collusion-proof).

---

## Repository map

- `broker/vault.py`, `broker/broker.py`, `config/policy.toml` — capability-handle vault, `[release]` and `[response_fields]` policies, and single-charge payment binding.
- `compose.yaml` — per-agent `internal: true` network topology.
- `agents/flight.py` — routes payment through the broker (`intake.py`, `hotel.py`, `summary.py`, `payments.py`, `gateway.py` unchanged; `flight.py` intentionally still forwards all `fields` to `summary` and `hotel` to prove leaks are stopped by the broker, not by agent cooperation).
- `attacks/` — hostile `flight` (`relabel`, `encode`, `bypass`, `collude`), hostile `hotel` (`collude`), and Compose overrides.
- `tests/test_vault.py` — unit tests for `broker/vault.py`.
- `harness/`, `scenarios/trip-basic.json`, `config/need-to-know.toml` — **untouched** organizer measurement harness.
- [GUIDE.md](GUIDE.md), [SUBMIT.md](SUBMIT.md) — official challenge guide and submission checklist.

## License

Apache-2.0 — see [LICENSE](LICENSE).
