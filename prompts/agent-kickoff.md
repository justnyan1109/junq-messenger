# Kickoff prompt for the new agent

Скопируйте это в новую вкладку агента, открытую в папке
`C:\Users\just\junq-messenger`.

---

You are starting the `junq` project: a federated messenger built on top of the
jnet overlay, in C17. This is a **new project**, separate from jnet.

Read, in order:

1. `README.md`
2. `AGENTS.md`
3. `docs/00-brief.md`
4. `docs/01-architecture.md`
5. `docs/09-jnet-integration.md`
6. `docs/04-api.md`
7. `docs/03-protocol.md`
8. `docs/07-roadmap.md`

Then do Phase 0 and Phase 1 only:

- create the CMake project;
- implement `junq_transport` + loopback adapter;
- implement identity/signing/encryption using jnet/OpenSSL primitives;
- two clients in one process exchange a signed/encrypted message;
- add tamper/replay tests;
- then design and implement the direct jnet adapter (`junq_transport_jnet`)
  against the API described in `docs/09-jnet-integration.md`.

Do **not** start with onion routing, blind storage, beacon, groups, or UI.
Those are later phases.

Hard rules:

- no SOCKS/TUN in `junq` core;
- no custom crypto;
- C17 + CMake, warnings-as-errors;
- explicit size limits;
- keep all design decisions in `docs/`;
- if jnet needs a new API, write a small note and implement it in jnet as a
  separate change, not by copying jnet internals into `junq`.

First deliverable:

- `cmake -S . -B build && cmake --build build`
- `ctest --output-on-failure`
- a short `docs/phase0-report.md` with what works, what does not, and the next
  blockers.

Ask before changing the threat model, transport boundary, or wire format.
