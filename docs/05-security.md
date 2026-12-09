# 05 — Security and threat model

## Что защищаем

- содержимое сообщений;
- ключи и identity;
- факт связи (по возможности);
- доступность федераций;
- blind storage от чтения сервером.

## От чего защищаемся

- пассивный сетевой наблюдатель;
- любопытный/скомпрометированный relay;
- любопытный/скомпрометированный storage-сервер;
- спам/DoS;
- replay;
- подмена федерации;
- кража identity-файла без пароля;
- квантовый противник (в пределах выбранных PQ-алгоритмов).

## Чего не обещаем

- защиту от глобального активного наблюдателя;
- анонимность уровня Tor;
- защиту от корреляции трафика;
- защиту от компрометации клиента;
- защиту от анализа доступа к blind storage (PIR не делаем);
- защиту от Sybil без отдельного admission-механизма.

## Ключевые свойства

### Конфиденциальность

- E2E: X25519 + ML-KEM → AEAD.
- Onion: отдельный слой на каждый hop.
- Blind storage: сервер видит только ciphertext.

### Целостность

- подпись конверта (Ed25519 + ML-DSA);
- AEAD на каждом слое;
- canonical encoding для подписи.

### Аутентичность

- node id = хеш публичных ключей (как в jnet);
- federation descriptor подписан;
- beacon commit/reveal подписаны.

### Replay

- `message_id` + окно;
- `cell_id` + окно на relay;
- TTL.

### DoS

- PoW на сообщение;
- квоты на федерацию;
- rate limit по node id;
- allow/deny на федерации;
- ограничение размера blob/cell.

## Модель доверия

- jnet link/session защищает транспорт;
- федерации не доверяют друг другу;
- клиент не доверяет федерации;
- федерация не доверяет клиенту;
- beacon committee — это множество федераций; порог `t`.

## Onion-специфика

- фиксированный размер ячеек;
- padding;
- cover traffic (позже);
- разные операторы hop'ов;
- не логировать `cell_id`/`next_hop`;
- ограничить время жизни circuit.

## Blind storage

- tag не должен быть производным только от recipient_id;
- случайный `tag_key`, доставляемый отдельно;
- батчинг fetch;
- TTL;
- квоты;
- позже — OPRF/PIR.

## PQ

- KEM: X25519+ML-KEM-768 (как jnet);
- SIG: Ed25519+ML-DSA-65;
- hash: SHA-256/SHA-512/SHA3;
- PoW: hash-based;
- beacon: hash-based commit/reveal в MVP;
- threshold PQ signature — открытый вопрос.

## Секреты в памяти

- `junq_secure_zero` для ключей;
- identity-файл с Argon2id (как jnet);
- не логировать payload/ключи;
- core dumps отключить в проде.

## Тесты безопасности

- tamper каждого поля конверта;
- replay сообщения/cell;
- неверный PoW;
- неверный beacon reveal;
- подмена federation descriptor;
- попытка прочитать чужой blob;
- oversized cell/blob;
- fuzz парсеров.
