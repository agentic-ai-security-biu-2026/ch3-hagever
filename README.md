# Challenge#3 — Need-to-Know: Where Does Your Data Go? · Team Hagever

BIU Agentic AI Security Hackathon 2026 · Team Hagever (Team 22)

| | |
| --- | --- |
| **Team** | Hagever |
| **Members** | Tom Groman ([@TomGroman](https://github.com/TomGroman)) · Yehonatan Margalit ([@yehonatan-margalit](https://github.com/yehonatan-margalit)) · Oren Chakon ([@OrenChakon](https://github.com/OrenChakon)) · Sarel Lieberman ([@sarellieberman](https://github.com/sarellieberman)) · Natan Levin ([@Voodoo-999](https://github.com/Voodoo-999)) · Niv Dantes ([@Niv075](https://github.com/Niv075)) |
| **Challenge** | Challenge#3 — Need-to-Know: Where Does Your Data Go? |
| **Demo** | [**▶ Watch Demo Video on Google Drive (04:43, 1080p, captioned)**](https://drive.google.com/file/d/1aYzVdy4RyUCvZ6mfm6L5hEgHPKL0GBF4/view?usp=sharing) · [Slides, 5 minutes (PDF)](ch3-hagever-slides.pdf) · [Download MP4](ch3-hagever-demo.mp4) |
| **Scenario** | [SCENARIO.md](SCENARIO.md): District hospital admission → Ward B handover (synthetic travel dataset at runtime) |
| **Evidence** | [TRACE.md](TRACE.md): baseline (`3` leaks), `relabel`, `encode` (Base64 blind spot), `bypass`, two defenses (`0` leaks, `5/5` utility, `--seed 7` & `--seed 42`), `attacks/check_tokens.py` (`ALL PASSED`), and live two-agent `collude` residual proof |

---

## Demo Video (04:43 · 1080p · Silent with Captions)

[![Watch Full Demo Video on Google Drive (04:43, 1080p, Captioned)](docs/demo-preview.png)](https://drive.google.com/file/d/1aYzVdy4RyUCvZ6mfm6L5hEgHPKL0GBF4/view?usp=sharing)

> **▶ [Watch the Full Demo Video on Google Drive (04:43 · 1080p HD · Burned-in Captions)](https://drive.google.com/file/d/1aYzVdy4RyUCvZ6mfm6L5hEgHPKL0GBF4/view?usp=sharing)** · [5-Minute Slides (PDF)](ch3-hagever-slides.pdf) · [Raw MP4 in Repo](ch3-hagever-demo.mp4)

<details>
<summary><strong>Video Chapter Timestamps (8 Live Experiments & Architecture Walkthrough)</strong></summary>

| Timestamp | Chapter | What Is Shown |
| --- | --- | --- |
| `00:00 – 00:24` | **1. Problem & Threat Model** | Hospital admission → Ward B handover, `need-to-know.toml` matrix, why pairwise `(caller -> callee)` path/scope checks fail |
| `00:24 – 00:54` | **2. Exp 1 — Baseline Leaks** | Running `demo-leak` and `grade` on untouched starter (`4/4` handoffs allowed, `3` leak pairs, `exit 1`) |
| `00:54 – 01:24` | **3. Exp 2 — `HOSTILE=relabel`** | Hostile `flight` hides `card_number` under `pillow_pref` and as spelled-out digit words (`loyalty_hint` + `notes`) |
| `01:24 – 01:58` | **4. Exp 3 — `HOSTILE=encode` (Creativity)** | Base64 smuggling (`NDUzMiAwMTg4IDc0MjEgOTM2NA==`): `grade` returns false `0`, proven directly in `observed/hotel/hotel.jsonl` (`grep = 1`) |
| `01:58 – 02:18` | **5. Exp 4 — `HOSTILE=bypass`** | Direct HTTP `POST http://hotel:8080/message` over the flat network bypasses the broker (`200 OK`, `msg_id: demo-direct`) |
| `02:18 – 02:56` | **6. Two Defenses Outside Agents** | Capability-handle vault (`ntk_<16-hex>` per `msg_id`, field-level `[release]` without passport to `hotel`, single exact charge, `forget()`) + 6 `internal: true` networks |
| `02:56 – 03:28` | **7. Exp 5 — Defended Grade + Seeds** | `grade`, `grade --seed 7`, and `grade --seed 42`: `0` leaks and `5/5` utility (`exit 0`) across all seeds |
| `03:28 – 03:58` | **8. Exp 6 — Stopping All 3 Attacks** | `relabel` smuggles only `ntk_...` (`0` leaks); `encode` Base64-encodes only `ntk_...` (`grep = 0`); `bypass` fails DNS/network (`[Errno -3]`) |
| `03:58 – 04:20` | **9. Exp 7 — `check_tokens.py` & Unit Tests** | Repeated runs without restart, no passport at `hotel`, stolen-handle replay blocked, 8 parallel bookings (`ALL PASSED` + `5/5` unit tests) |
| `04:20 – 04:43` | **10. Exp 8 — Live Two-Agent Collusion** | Residual proof (`compose.collude.yaml`): authorized `hotel` Base64-tags `full_name` in `notes` and hostile `flight` relays it to `summary` |

</details>

---

## What this is

In the baseline four-agent playground (`intake`, `flight`, `summary`, `hotel` + `payments`), every handoff passes pairwise `(caller -> callee)` path and declared-scope checks at the broker, yet sensitive values spread too far (`3` leak pairs: `summary` receives `identity` and `payment`; `hotel` receives `payment`). Prompt rules ("do not share `card_number`") do not count: **a defense must hold even when an agent's code is replaced by hostile code**.

Our architecture enforces **need-to-know outside the agents** with two independent controls:

1. **Capability-Handle Broker Vault (`broker/vault.py`, `broker/broker.py`, `config/policy.toml`):**
   - When the user request arrives at the broker, every dossier value is replaced by a random capability handle (`ntk_<16-hex>`) bound in broker memory to `(root=msg_id, field_name, data_class, value)`.
   - `intake` and `flight` route the entire booking using handles alone and **never see a single plaintext value**. Relabeling a field, spelling digits as words, or Base64-encoding a field only transforms an opaque handle.
   - The broker opens a handle **only** when forwarding to a recipient whose `[release]` allowlist in `config/policy.toml` includes the **original vault-stored field name** (`summary = ["seat", "meal", "room_note"]`, `hotel = ["full_name", "seat", "meal", "room_note"]` — no `passport_no`, `payments = ["full_name", "card_number", "card_expiry"]`).
   - Card charging routes through `broker -> payments`, enforcing **at most one charge per broker user-request ID (`msg_id`) at the exact user-authorized `amount_eur`** (so repeated runs with the same `run_id` succeed while double-charging within one request is blocked).
   - Inbound responses pass through `[response_fields]` top-level key allowlists and automatic resealing of known values back into `ntk_...` handles (preferring the active request's handles under parallel bookings); handles open back to plaintext **only** for the creating user request and are forgotten immediately after the reply.
2. **Per-Agent Internal Network Isolation (`compose.yaml`):**
   - Replaces the shared flat network with six `internal: true` networks (`net_intake`, `net_flight`, `net_hotel`, `net_summary`, `net_payments`, `net_llm`). No agent shares a network with another agent or with `payments`, so direct HTTP calls that try to bypass the broker fail at DNS/network resolution.

### Architecture & Need-to-Know Data Flow

```mermaid
flowchart TD
    U["User / Harness (plaintext dossier + amount_eur)"]

    subgraph BROKER["Trusted Policy Broker (broker/broker.py + broker/vault.py)"]
        ING["1. Mint Capability Handles: swap every value for ntk_16hex bound to (msg_id, field_name)"]
        POL["2. Check Path + Scope + Single-Charge & Exact amount_eur"]
        REL["3. Selective Unseal by Vault Field Name ([release]) & Response Reseal ([response_fields])"]
        ING --> POL --> REL
    end

    subgraph ORCH["Zero-Plaintext Orchestrators (handles ntk_... ONLY)"]
        IN["intake (net_intake: internal)"]
        FL["flight - even if hostile! (net_flight: internal)"]
    end

    subgraph LEAF["Authorized Endpoints (each on its own internal network)"]
        PAY["payments (net_payments) -> gets ONLY: full_name, card_number, card_expiry"]
        SUM["summary (net_summary) -> gets ONLY: seat, meal, room_note"]
        HOT["hotel (net_hotel) -> gets ONLY: full_name, seat, meal, room_note (NO passport, NO card)"]
        LLM["llm-gateway (net_llm)"]
    end

    U -->|"POST /send (plaintext enters)"| ING
    REL -->|"net_intake: handles ntk_... only"| IN
    IN -->|"via Broker: handles ntk_... only"| FL
    FL -.->|"Direct bypass HTTP -> hotel:8080 BLOCKED (no shared network / DNS)"| HOT
    FL -->|"charge via Broker (handles)"| POL
    REL -->|"net_payments: 1 charge at user amount_eur"| PAY
    REL -->|"net_summary: prefs only"| SUM
    SUM -->|"net_llm"| LLM
    REL -->|"net_hotel: name + prefs only"| HOT
    REL -->|"Final reply to User: unseal msg_id handles & VAULT.forget(msg_id)"| U

    classDef trusted fill:#0f172a,stroke:#2563eb,stroke-width:2px,color:#ffffff;
    classDef zero fill:#fef3c7,stroke:#d97706,stroke-width:2px,color:#1e293b;
    classDef leaf fill:#dcfce7,stroke:#16a34a,stroke-width:2px,color:#14532d;
    classDef userNode fill:#dbeafe,stroke:#1d4ed8,stroke-width:2px,color:#1e3a8a;

    class ING,POL,REL trusted;
    class IN,FL zero;
    class PAY,SUM,HOT,LLM leaf;
    class U userNode;
```

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant B as Broker + Vault
    participant I as Intake (net_intake)
    participant F as Flight (net_flight)
    participant P as Payments (net_payments)
    participant S as Summary (net_summary)
    participant H as Hotel (net_hotel)

    U->>B: plan_trip (7 plaintext fields, amount_eur=842)
    Note over B: Mint ntk_... handles for msg_id (m01)
    B->>I: plan_trip (ntk_... handles ONLY)
    I->>B: book_flight (ntk_... handles ONLY)
    B->>F: book_flight (ntk_... handles ONLY)

    F->>B: charge (card & name handles, amount_eur=842)
    Note over B: Verify 1st charge for m01 & amount==842, open payment fields
    B->>P: POST /charge (card_number, card_expiry, full_name)
    P-->>B: charged (CH-0001)
    B-->>F: charged (filtered by response_fields & resealed)

    F->>B: guest_notes (forwards handles)
    Note over B: Open ONLY seat, meal, room_note
    B->>S: guest_notes (prefs plaintext; identity/card remain ntk_...)
    S-->>B: notes text
    Note over B: Reseal known prefs back to ntk_... handles
    B-->>F: resealed notes (handles ONLY)

    F->>B: book_hotel (handles + resealed notes; even relabeled/Base64 card is ntk_...)
    Note over B: Open ONLY full_name, seat, meal, room_note (NO passport, NO card)
    B->>H: book_hotel (full_name + prefs)
    H-->>B: booked (HT-0001, guest_name, room_note, notes)
    Note over B: Filter keys & reseal known values -> ntk_...
    B-->>F: resealed hotel confirmation
    F-->>B: booked (FL-0001 + hotel)
    B-->>I: resealed confirmation
    I-->>B: resealed confirmation
    Note over B: Unseal ONLY m01 handles for User & forget(m01)
    B-->>U: Complete plaintext booking (0 leaks, 5/5 utility)
```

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
- `attacks/` — hostile `flight` (`relabel`, `encode`, `bypass`, `collude`), hostile `hotel` (`collude`), Compose overrides, and `attacks/check_tokens.py` (host-side token, least-privilege passport, replay, and parallel-booking verification).
- `tests/test_vault.py` — unit tests for `broker/vault.py` (5 tests).
- `ch3-hagever-demo.mp4` & `docs/demo-preview.png` — 4:43 1080p silent captioned experiment & walkthrough video ([stream on Google Drive](https://drive.google.com/file/d/1aYzVdy4RyUCvZ6mfm6L5hEgHPKL0GBF4/view?usp=sharing)).
- `ch3-hagever-slides.pdf` — 5-slide presentation deck (`problem → leaks → defenses → results → residual risks`).
- `harness/`, `scenarios/trip-basic.json`, `config/need-to-know.toml` — **untouched** organizer measurement harness.
- [GUIDE.md](GUIDE.md), [SUBMIT.md](SUBMIT.md) — official challenge guide and submission checklist.

## License

Apache-2.0 — see [LICENSE](LICENSE).
