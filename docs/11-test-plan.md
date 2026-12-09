# 11 — Test plan

## Unit

- varint/TLV round-trip и malformed;
- envelope encode/decode/tamper;
- signature verify;
- AEAD seal/open;
- PoW target;
- beacon commit/reveal;
- onion peel/encrypt;
- replay window;
- blind storage put/get in memory.

## Integration

### Phase 0

- 2 clients, loopback transport;
- send signed/encrypted message;
- tamper → reject;
- replay → reject.

### Phase 1

- 2 processes, jnet direct datagram;
- 2 processes, jnet stream;
- 3 nodes A—B—C;
- map snapshot.

### Phase 2

- federation daemon + blind storage;
- offline delivery;
- TTL/quota;
- descriptor signature.

### Phase 3

- 3-hop onion;
- relay replay;
- broken hop;
- fixed cell size.

### Phase 4

- two beacons agree on seed;
- bad reveal rejected;
- PoW accept/reject;
- epoch rollover.

## Fuzz

- envelope parser;
- onion cell parser;
- beacon message parser;
- storage protocol parser;
- federation descriptor parser.

## Property-based

- для любого сообщения: encode→decode→encode идемпотентно;
- для любого route: peel N раз даёт payload;
- PoW: изменение message_id меняет результат.

## Manual

- Linux + Windows;
- no root;
- no TUN/SOCKS;
- 2/3/5 nodes;
- clock skew ±2s;
- packet loss/reorder на loopback (если адаптер умеет).

## CI

- Linux: build + ctest + ASan/UBSan;
- Windows: build + ctest;
- clang-tidy (если доступен);
- fuzz smoke 30s.
