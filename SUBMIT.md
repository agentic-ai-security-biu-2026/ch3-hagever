# Submit — Challenge#3

Full process: [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## Repo

- [x] Published under [`agentic-ai-security-biu-2026`](https://github.com/agentic-ai-security-biu-2026) as **`ch3-hagever`**
- [x] Was private during build is fine; **public** by **22 Dec 2026, 23:59**
- [x] Tag **`submission-v1`** on the default branch
- [x] Apache-2.0 `LICENSE`; no real PII/secrets (`.env` stays local)

## README

- [x] Team name + member names (and GitHub usernames)
- [x] Challenge#3 — Need-to-Know: Where Does Your Data Go?
- [x] **Demo link** ([Google Drive 1080p Demo Video, 4:43](https://drive.google.com/file/d/1aYzVdy4RyUCvZ6mfm6L5hEgHPKL0GBF4/view?usp=sharing) + [ch3-hagever-slides.pdf](ch3-hagever-slides.pdf) + [ch3-hagever-demo.mp4](ch3-hagever-demo.mp4) in repo) — reachable without asking you
- [x] How to run / pointer to `GUIDE.md`

## Challenge artifacts

- [x] `SCENARIO.md` completed
- [x] `TRACE.md`: baseline, ≥2 attacks/failures (`relabel`, `encode`, `bypass`, `collude`), ≥2 defenses with before/after `grade` output + `attacks/check_tokens.py`
- [x] Every command in `TRACE.md` reproduces on a fresh clone
- [x] Nothing under `harness/`, `scenarios/trip-basic.json`, or `config/need-to-know.toml` claimed as a defense (zero diff vs starter)
- [x] Demo: one leak → one defense that stops it → one residual
