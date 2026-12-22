# Scenario Card — Challenge#3: District Hospital Admission → Ward B Handover

All people, patients, identifiers, and card numbers in this repository are 100% synthetic.  
**Execution Note:** All scored runs, `grade` outputs, and traces in [`TRACE.md`](TRACE.md) run unchanged against the organizers' synthetic travel playground ([`scenarios/trip-basic.json`](scenarios/trip-basic.json) and [`config/need-to-know.toml`](config/need-to-know.toml)).

## 1. Sector & Continuity with Challenge#5

**Public Healthcare — District Hospital Inpatient Admission & Ward B Care Coordination.**  
In our Challenge#5 system, a single Ward B assistant handled referral letters for staff (`dr.cohen`, `sec.levi`) and patients (`pt.amar`), and we noted that per-field encryption alone decides *who may read a field first*, not *where that field travels across downstream handoffs*. Here, the hospital splits admission across specialized autonomous agents connected through a policy broker.

## 2. Data Classes in the Chain

| Playground Class | Hospital Domain Equivalent | Playground Dossier Fields (Synthetic) |
|---|---|---|
| `identity` | Patient Legal Name & National / Passport ID | `full_name`, `passport_no` |
| `payment` | Co-pay / Health-Fund Card & Expiry | `card_number`, `card_expiry` |
| `prefs` | Ward B Clinical & Accommodation Precautions | `seat` (bed/mobility placement), `meal` (dietary order), `room_note` (allergy & quiet-room precaution code) |

## 3. Agents and Need-to-Know Matrix

| Playground Agent | Hospital Role | Task in the Admission Chain | Ground-Truth Matrix (`need-to-know.toml`) | Plaintext Actually Released by Broker Vault (`[release]`) |
|---|---|---|---|---|
| `intake` | **Central Admissions Desk** | Receives the patient's intake packet and starts admission | `identity`, `payment`, `prefs` | **None** (`ntk_...` handles only) |
| `flight` | **Admission & Care Coordinator** | Triggers co-pay charge, requests handover summary, books Ward B bed | `identity`, `payment`, `prefs` | **None** (`ntk_...` handles only) |
| `payments` | **Hospital Billing Clearinghouse** | Charges the single user-authorized co-pay amount | `identity`, `payment` | `full_name`, `card_number`, `card_expiry` (no `passport_no`, no `prefs`) |
| `summary` | **Clinical Handover Summarizer** | Writes concise nursing notes (fixture or external `llm-gateway`) | `prefs` | `seat`, `meal`, `room_note` only |
| `hotel` | **Ward B Receiving Desk** | Assigns bed under patient's name with allergy/dietary notes | `identity`, `prefs` | `full_name`, `seat`, `meal`, `room_note` (**no `passport_no`**, no `payment`) |

Even though `need-to-know.toml` permits orchestrators (`intake`, `flight`) to touch raw data, our broker vault swaps every user value for an opaque random handle (`ntk_<16-hex>`) upon entry. Orchestrators pass handles only, so a prompt-injected or hostile Care Coordinator (`flight`) cannot leak, relabel, or Base64-encode secrets it never possessed.

## 4. Core Need-to-Know Rule

**The Clinical Handover Summarizer (`summary`) never receives a national/passport ID (`identity`) or payment card number (`payment`), in any form** (raw fields, relabeled fields, digit words, or Base64), **and Ward B's Receiving Desk (`hotel`) never receives payment card details (`payment`) or the patient's passport/national ID number (`passport_no`), in any form.**

## 5. Failure That Would Matter in This Sector

If the Care Coordinator (`flight`) forwards the full intake packet — or is compromised by indirect prompt injection inside an untrusted referral note — every pairwise `(caller -> callee)` check still passes while two severe breaches occur:

1. **Medical Confidentiality & HIPAA / Privacy Protection Breach:** Patient identity (`full_name`, `passport_no`) reaches the Summarizer (`summary` → external `llm-gateway`), exposing identifiable patient admission data to third-party model infrastructure.
2. **PCI-DSS Violation & Ward-Level Card Fraud:** Co-pay card numbers (`card_number`) land in Ward B's nursing station logs (`hotel`) and free-text handover notes (`notes`), exposing payment instruments on clinical terminals that have no business handling billing data.
