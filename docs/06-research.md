# 06 — Research notes

## Yggdrasil

Плюсы:

- overlay на TCP, IPv6-адреса из ключей;
- tree routing, coords;
- работает как TUN/ SOCKS.

Минусы для мессенджера:

- C++/Go реализация, не C-библиотека для встраивания;
- приложение вынуждено идти через TUN/SOCKS;
- нет прямого stream/datagram API для приложения;
- нет понятия федераций, blind storage, onion, beacon;
- ограниченная observability карты сети.

Вывод: jnet уже ближе к тому, что нужно (C, node facade, E2E, map), но ему
не хватает прямого API и надёжного stream.

## drand

- threshold BLS beacon;
- хорошие свойства непредсказуемости;
- BLS не PQ-friendly;
- для PoW-сида в MVP можно использовать commit/reveal на хешах;
- позже — PQ threshold signature или гибридная схема.

## Tor / onion

- fixed cells, слои AEAD, circuit;
- relay видит только соседей;
- глобальный наблюдатель всё равно опасен;
- для MVP 3 hop'а и padding;
- не делать собственную криптографию.

## Nym / Loopix

- cover traffic, delay, mixnet;
- сильная анонимность, высокая цена;
- для MVP — не тащить; заложить поля для padding/cover.

## Matrix

- федерации, серверы, event DAG;
- удобная модель федераций;
- но серверы видят метаданные и часто содержимое;
- blind storage и onion — наше отличие.

## Signal

- E2E, double ratchet, sender keys;
- хорошая модель 1:1 и групп;
- нет федераций/анонимной доставки;
- можно взять идеи для conversation layer.

## Nostr

- простые подписанные события, relay;
- нет E2E по умолчанию;
- хороший пример минимального протокола.

## Briar / Cwtch

- P2P, offline, onion;
- полезны как примеры UX;
- разные transport-модели.

## C-библиотеки

- OpenSSL 3 — KEM/SIG/AEAD/hash;
- liboqs — PQ fallback;
- libsodium — классика;
- jnet уже инкапсулирует crypto-provider;
- не добавлять тяжёлые зависимости без нужды.

## Что проверить в jnet

- `jnet_node` уже даёт E2E и multi-hop;
- `jnet_node_known_ids` и `on_lookup_done` — зачатки карты;
- `jnet_node_send` — datagram, но без channel multiplexing;
- stream API отсутствует;
- route lookup/path есть, но наружу отдаётся ограниченно;
- `JNET_RTRACE` — хороший инструмент для отладки.

## Открытые исследования

- PQ threshold signature для beacon;
- OPRF/PIR для blind storage;
- cover traffic без взрыва трафика;
- Sybil resistance для федераций;
- размер onion cell vs MTU/фрагментация;
- multi-device identity.
