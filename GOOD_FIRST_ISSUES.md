# Good First Issues — ResilientMesh Protocol (RMP)

New here? Start below. Every task is small, has clear acceptance criteria,
and points to the exact files. No mesh experience required — but read
[`docs/SPEC.md`](docs/SPEC.md) (section 10) and [`CONTRIBUTING.md`](CONTRIBUTING.md)
first: **never present a simulated transport as real, and never promise
safety the protocol does not provide.**

Rules for all tasks: `pytest -q` must stay green (61 tests), the demo
(`scripts/demo_mesh.py`) must still pass, comments in simple American
English, and **do not rename identifiers** — no function, variable, class,
file, CLI flag, packet type, or protocol field/category names change.

---

## 1. Add a `--version` flag to the CLI

**Why:** users and bug reporters need a one-command way to say which
version they run. There is currently no version flag at all.

**Files:** `rmp/cli.py` (the `main()` argument parser; version is `0.1.0`
in `pyproject.toml`), new `tests/test_cli.py` (no CLI tests exist yet).

**Acceptance criteria:**
- `python -m rmp.cli --version` prints `rmp 0.1.0` (or equivalent) and exits 0.
- `python -m rmp.cli --help` still lists the `keygen`, `demo`, and `node` subcommands.
- A test in `tests/test_cli.py` asserts the version output.

## 2. Implement ACK delivery confirmation

**Why:** v0.1 has no delivery guarantee — the sender never knows if a
message arrived (`docs/SPEC.md`, sections 4.1 and 10). The `ACK` packet
type already exists and its payload is already specified, but nothing
sends or handles one. This is the first step of the v0.2 roadmap item
"ACK and delivery confirmation".

**Files:** `rmp/packet.py` (`PacketType.ACK`, payload `{"packet_id": "..."}`
per SPEC section 2.1), `rmp/node.py` (add the send/handle logic),
new `tests/test_ack.py` (or extend `tests/test_node.py`).

**Acceptance criteria:**
- A node can reply to a received packet with an ACK that carries the
  original `packet_id`.
- The original sender records the ACK (e.g. it can tell whether a given
  `packet_id` was acknowledged).
- ACKs are signed and verified like any other packet; a forged ACK is rejected.
- Tests cover: ACK sent, ACK received and recorded, forged ACK rejected.
- Document the behavior in `docs/SPEC.md` (section 4.1/4.3) and its limits
  (an ACK proves receipt by one node, not delivery through the whole mesh).

## 3. Add per-origin rate limiting to the router

**Why:** v0.1 has no defense against flooding (DoS) — `SECURITY.md`
(item 3) and `docs/SPEC.md` (section 10) both list it, and the v0.3
roadmap plans "basic DoS defenses: per-node rate limiting". This task is
the smallest useful piece of that.

**Files:** `rmp/router.py` (the `Router.handle()` path), `tests/test_router.py`.

**Acceptance criteria:**
- A configurable limit (e.g. max packets per second from one origin,
  default off or generous so existing behavior and tests do not change).
- Packets above the limit are dropped silently (no reply to the sender),
  and the drop is countable/visible for debugging.
- Legitimate traffic under the limit is unaffected — all existing tests
  still pass unchanged.
- Tests cover: burst above the limit gets dropped, traffic under the limit
  passes, different origins have independent limits.

## 4. Write a packet-size breakdown report (LoRa fit)

**Why:** a signed JSON packet is ~350 bytes and does not fit a 200-byte
LoRa frame (`docs/SPEC.md`, section 6.3; proven by
`test_lora_rejeita_pacote_grande` in `tests/test_transports.py`). The v0.2
fix is compact binary encoding (e.g. CBOR) or fragmentation — but nobody
has measured *where* the bytes go. This report guides that work.

**Files:** new `scripts/packet_size.py` (or a test in `tests/test_packet.py`),
using `rmp/packet.py` (`Packet`, `canonical_bytes`).

**Acceptance criteria:**
- Builds a typical signed `TEXT` packet and an `SOS` packet and prints the
  byte size of each field (`signature`, `origin_pubkey`, `payload`, …)
  and the total, plus the 200-byte LoRa limit for comparison.
- No behavior change: this only measures and reports.
- Output is deterministic (fixed keys/text, no randomness in the sizes).

## 5. Add a `--seed` flag to the demo command

**Why:** `scripts/demo_mesh.py` already accepts a `seed` (default 7) for
reproducible runs, but `python -m rmp.cli demo` ignores command-line
arguments, so the seed cannot be changed from the CLI.

**Files:** `rmp/cli.py` (`cmd_demo` and the `demo` subparser),
`scripts/demo_mesh.py` (`run_demo(seed=...)` already exists).

**Acceptance criteria:**
- `python -m rmp.cli demo --seed 42` runs the demo with seed 42;
  `python -m rmp.cli demo` still defaults to seed 7.
- An invalid seed (e.g. a non-integer) fails with a clear error, not a traceback.
- A test in `tests/test_cli.py` covers the flag parsing.

## 6. Give the CLI friendly errors for a missing identity file

**Why:** `rmp node --identity missing.pem ...` currently fails with a raw
traceback. A first-time user should get one clear line telling them what
went wrong and what to do.

**Files:** `rmp/cli.py` (`cmd_node`, and `cmd_keygen` if it has the same
problem — check first).

**Acceptance criteria:**
- Missing identity file → a clear message naming the file, plus a hint
  (`run: python -m rmp.cli keygen --out identity.pem --name <name>`),
  exit code non-zero, no traceback.
- Same treatment for an unreadable/corrupt identity file, if it currently
  tracebacks (verify the current behavior first and note it in the PR).
- A test in `tests/test_cli.py` covers the missing-file case.
- Do not change any existing CLI flag names or behavior for valid input.

## 7. Add a runnable end-to-end encryption example

**Why:** E2EE works in v0.1 (`Node.send_text(..., encrypt_to=...)` +
`Node.decrypt_text()` in `rmp/node.py`, tested in `tests/test_node.py`),
but there is no copy-paste example showing two nodes exchanging an
encrypted message. New contributors keep asking how it is used.

**Files:** new `docs/EXAMPLES.md`, using `rmp/node.py` and `rmp/identity.py`.

**Acceptance criteria:**
- A short, runnable example: node A encrypts a text to node B's X25519
  public key, B decrypts it, and a relay in the middle cannot read it
  (show the relay seeing only ciphertext).
- The example runs as written (test it, or add it as a test that executes
  the snippet).
- States the v0.1 limit plainly: keys must be exchanged out of band
  (SPEC section 5.3) — no PKI or automatic key announcement yet.

---

*Want something bigger? See [`ROADMAP.md`](ROADMAP.md) (v0.2: real BLE /
Wi-Fi Direct on Android, compact encoding, signed presence beacons) and
open an issue first to discuss the approach before writing code.*
