# 10 — Decisions (ADR-lite)

## D1. Separate project

`junq` — отдельный проект. jnet — зависимость/транспорт, не место для
мессенджера.

## D2. Transport adapter boundary

Ядро `junq` работает через `junq_transport`. jnet — первый адаптер, но не
единственный. Это позволяет тестировать на loopback и позже добавить QUIC/Tor.

## D3. Direct jnet API, not TUN/SOCKS

Мессенджер не использует TUN, SOCKS и системный роутинг. Нужен прямой
datagram/stream API jnet.

## D4. Onion 3 hops in MVP

3 hop'а достаточно для MVP. Позже — настраиваемое число и cover traffic.

## D5. Beacon: hash commit/reveal

PQ-friendly commit/reveal на SHA-256/512, эпоха 10–15 с. Threshold BLS/VRF —
позже, если понадобится более сильная непредсказуемость.

## D6. Canonical TLV/varint for MVP

Свой канонический TLV/varint проще и ближе к jnet. CBOR можно добавить позже,
но только с каноническим encoding.

## D7. Blind storage is opaque

Сервер хранит ciphertext + tag + TTL. Он не знает получателя/содержимое.
Tag не должен быть `H(recipient_id)`.

## D8. No custom crypto

Только проверенные примитивы через jnet/OpenSSL/liboqs.

## D9. C17, no C++

Проект на C, как jnet. C++ GUI/обвязка — отдельно.

## D10. Explicit limits

Все буферы, cell, blob, hop count, сообщения — с явными лимитами.
