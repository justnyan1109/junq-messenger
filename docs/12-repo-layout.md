# 12 — Suggested repository layout

```text
junq-messenger/
  CMakeLists.txt
  cmake/
    junq_warnings.cmake
  README.md
  AGENTS.md
  docs/
  include/junq/
    junq.h
    status.h
    clock.h
    buf.h
    config.h
    node_id.h
    roles.h
    map.h
    transport.h
    envelope.h        (этап 5)
    cell.h            (этап 5)
    onion.h           (этап 6)
  src/
    core/
      status.c
      clock.c
      buf.c
      config.c
    net/
      node_id.c
      roles.c
    transport/
      transport.c
      transport_internal.h
      loopback.c
      jnet.c          (этап 3, нужен снапшот jnet)
    service/
      (обработчик входящих ячеек, этап 6)
    client/
      (маршрут и отправка, этап 6–7)
  tools/
    junq_node.c
    junq_client.c
    junqctl.c
  tests/
    test.h
    test_status.c
    test_clock.c
    test_buf.c
    test_config.c
    test_roles.c
    test_loopback.c
    test_envelope.c   (этап 5)
    test_onion.c      (этап 6)
  fuzz/
    fuzz_envelope.c   (этап 5)
    fuzz_onion.c      (этап 6)
```

## CMake targets

- `junq_core` — static library (`libjunq_core.a`);
- `junq-client` — client CLI;
- `junq-node` — service node daemon;
- `junqctl` — local status/diagnostics;
- `test_*` — CTest;
- `fuzz_*` — optional.

## Include rules

- Public headers only in `include/junq/`;
- no jnet internal headers in public API;
- `junq_transport_jnet` can include jnet public headers;
- internal headers in `src/`.

## Naming

- `junq_*` for public symbols;
- `junq_status` negative codes;
- `JUNQ_MAX_*` constants;
- callbacks synchronous.

## First files

1. `include/junq/transport.h`
2. `src/transport/loopback.c`
3. `tests/test_loopback.c`
4. `include/junq/envelope.h`
5. `tests/test_envelope.c`

Do not start with `onion.c`.
