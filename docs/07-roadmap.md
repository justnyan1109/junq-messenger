# 07 — Roadmap and acceptance criteria

## Phase 0 — Transport boundary

Цель: `junq` работает без jnet, на loopback.

- [ ] CMake-проект, C17, warnings-as-errors.
- [ ] `junq_transport` + loopback adapter.
- [ ] Два клиента в одном процессе обмениваются сообщением.
- [ ] Identity: Ed25519+ML-DSA через jnet/OpenSSL.
- [ ] Детерминированные часы.

Acceptance:

- `ctest` зелёный;
- сообщение доставляется, подпись проверяется, tamper отклоняется.

## Phase 1 — jnet direct transport

Цель: без SOCKS/TUN.

- [x] В jnet: `jnet_node_send_channel`/`on_channel_message` (базовая версия).
- [x] В jnet: `jnet_node_stream` (sliding window, multi-hop, idle timeout).
- [x] В jnet: `jnet_node_map_snapshot` + map events (self/direct links/known ids; coords).
- [x] В jnet: `JNET_ERR_NO_ROUTE`, tracked receipts, fuzz channel-парсера.
- [ ] `junq_transport_jnet`.
- [ ] 2-node direct message.
- [ ] 3-node multi-hop direct message.

Acceptance:

- два процесса на loopback без root;
- A→C через B;
- карта содержит A/B/C, coords/parent/root;
- нет TUN/SOCKS в коде `junq`.

## Phase 2 — Envelope and federation

- [ ] Конверт, canonical encoding, подпись.
- [ ] `junq_federation` daemon.
- [ ] Federation descriptor и gossip.
- [ ] Blind storage put/get.
- [ ] Offline delivery: A→F, B→F.

Acceptance:

- сервер не может прочитать payload;
- B получает сообщение после офлайна;
- TTL/квоты работают;
- replay отклоняется.

## Phase 3 — Onion

- [ ] Cell format, padding, fixed size.
- [ ] Replay window на relay.
- [ ] 3-hop route.
- [ ] Onion store/fetch.
- [ ] Ошибки hop'ов и таймауты.

Политика padding/cover/батчинга описана в
[13-mixnet-policy.md](13-mixnet-policy.md).

Acceptance:

- A→R1→R2→R3→B;
- каждый relay видит только `next_hop`;
- неверный MAC/размер/повтор отклоняются;
- 4 KB cell проходит без TUN.

## Phase 4 — Beacon and PoW

- [ ] Commit/reveal.
- [ ] Epoch 10–15 s.
- [ ] Проверка seed всеми участниками.
- [ ] PoW на message.
- [ ] Адаптивная сложность.

Acceptance:

- два независимых процесса получают одинаковый seed;
- неверный reveal отклоняется;
- PoW проверяется, спам без PoW отклоняется.

## Phase 5 — Groups, attachments, UX

- [ ] Sender keys / group envelope.
- [ ] Чанки и resume для файлов.
- [ ] CLI/TUI.
- [ ] Локальный HTTP API для GUI.
- [ ] Метрики/health.

## Phase 6 — Hardening

- [ ] Fuzz конвертов/cell/beacon.
- [ ] ASan/UBSan.
- [ ] Rate limit/abuse.
- [ ] Cover traffic/padding policy.
- [ ] Multi-device.

## Что делать первым

1. Не начинать с onion и beacon.
2. Сначала Phase 0 + Phase 1, потому что без прямого API всё остальное
   будет костылём.
3. Параллельно вести `docs/08-open-questions.md` и фиксировать решения.
