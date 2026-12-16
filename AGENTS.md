# AGENTS.md — rules for the new project

You are starting a new project, **not** continuing jnet. The jnet codebase is
a dependency and reference, not the place for messenger code.

## First 30 minutes

1. Read `README.md` and `docs/00-brief.md`.
2. Read `docs/01-architecture.md` and `docs/09-jnet-integration.md`.
3. Read `docs/04-api.md` and `docs/03-protocol.md`.
4. Read `docs/07-roadmap.md`.
5. Do not write onion/beacon code before transport and direct messaging work.

## Hard constraints

- C17 + CMake.
- No C++.
- No SOCKS/TUN in `junq` core.
- No custom cryptography; use jnet/OpenSSL/liboqs primitives.
- No hidden global state; inject allocator/time where practical.
- Explicit size limits.
- Windows + Linux first; macOS later.
- Keep the project buildable with warnings-as-errors.
- Every parser gets a fuzz target if it handles untrusted bytes.

## Repository boundary

- This project may depend on jnet headers/library.
- Do not modify jnet unless a task explicitly says so.
- If jnet needs a new API (stream/map/datagram), write a small design note and
  implement it in jnet as a separate change, with tests.
- Do not copy jnet internals into `junq`.

## Definition of done for Phase 0

- `cmake -S . -B build && cmake --build build` works.
- `ctest --output-on-failure` green.
- Two clients exchange a signed/encrypted message over loopback.
- Tampered message is rejected.
- No TUN/SOCKS/root required.

## Definition of done for Phase 1

- `junq` talks to jnet via `junq_transport_jnet`.
- Two processes exchange messages without TUN/SOCKS.
- Three-node A—B—C path works.
- Map snapshot includes all three nodes.
- README documents how to run it.

## Style

- Public header names: `junq_*`.
- Error codes: negative `junq_status`.
- Callbacks are synchronous; no re-entrancy into the same object.
- Document every field with a size limit and lifetime.
- Prefer one clear implementation over abstraction for its own sake.

## When unsure

- Ask the user before changing the threat model or transport boundary.
- Keep open questions in `docs/08-open-questions.md`.
- Write an ADR for decisions that are hard to reverse.
