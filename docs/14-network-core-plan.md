# 14 — Network core plan

Статус: рабочий план этапа «сетевой каркас». Написан до кода.

## 1. Что строим на этом этапе

Цель — не мессенджер, а проверяемый сетевой каркас:

1. `junq-node` (сервисная нода) и `junq-client` (клиент) — разные роли,
   разные бинарники, одна библиотека `junq_core`.
2. Клиент подключается к сервисной ноде и отправляет сообщение.
3. Нода принимает, пересылает и позже хранит ячейки.
4. Onion из трёх сервисных нод: relay видит только следующий hop.
5. Всё поверх jnet напрямую, без TUN/SOCKS.
6. Демо: 3 ноды + 2 клиента на loopback.

Границы этапа: без UI, групп, вложений, beacon/PoW и blind storage. Для них
оставляются точки расширения, но код не пишется.

## 2. Проверка окружения (до кода)

| Что | Факт | Следствие |
|---|---|---|
| Компилятор | MSYS2 mingw64 GCC 16.2.0 | основной Windows-путь |
| CMake | 4.5.1 | ок |
| Ninja | есть в mingw64/bin | ок |
| OpenSSL | заголовки в `C:\msys64\mingw64\include\openssl` | примитивы доступны |
| `third_party/jnet` | submodule `3d9b01b`, read-only | recursive clone |
| git | нет в Windows PATH; есть в WSL 2.53 | репозиторий инициализирован через WSL |
| WSL | Ubuntu, GCC 15.2 | Linux-сборка и ASan проверены |

`C:\Users\just\jnet` не читался и не изменялся: это прямо запрещено
заданием. Вендорный снапшот `third_party/jnet` (коммит `3d9b01b`) в
репозитории отсутствует. Без него нельзя проверить фактический API
`third_party/jnet/include/jnet` и нельзя собрать `junq_transport_jnet`.
Это зафиксировано в [15-jnet-gaps.md](15-jnet-gaps.md).

Практический вывод: этапы 0–2 делаются полностью и проверяются. Этап 3
проектируется и кодируется только после появления снапшота; интерфейс
транспорта и loopback-адаптер делаются так, чтобы jnet-адаптер занял своё
место без изменения ядра.

## 3. Имена и границы

- Проект: `junq-messenger`, библиотека `libjunq`, CMake-target `junq_core`.
- Публичные заголовки: `include/junq/*.h`.
- Префикс символов: `junq_`, константы `JUNQ_*`, ошибки `junq_status`.
- Бинарники: `junq-node`, `junq-client`, `junqctl`.
- Исходники инструментов: `tools/junq_node.c`, `tools/junq_client.c`,
  `tools/junqctl.c` (имена файлов через `_`, имена бинарников через `-`).
- `junq_core` не включает заголовки внутренностей jnet. Только
  `junq_transport_jnet` видит публичные заголовки jnet.
- C17, без C++, без скрытого глобального состояния.

## 4. Модули

```text
include/junq/
  junq.h            umbrella
  status.h          коды ошибок + строки
  clock.h           инъекция времени, monotonic/manual
  buf.h             буфер с фиксированной ёмкостью
  config.h          key=value конфиг с лимитами
  node_id.h         32-байтовый идентификатор
  transport.h       интерфейс транспорта
  roles.h           флаги ролей и проверки
  map.h             снимок карты
  envelope.h        конверт (этап 5)
  cell.h            ячейка (этап 5)
  onion.h           onion (этап 6)

src/core/           status, clock, buf, config
src/net/            node_id, роли, проверки, reconnect (позже)
src/transport/      transport.c, loopback.c, jnet.c (позже)
src/service/        обработчик входящих ячеек (этап 6)
src/client/         построение маршрута/отправка (этап 6–7)
tools/              junq-node, junq-client, junqctl
tests/              unit + integration + negative
```

Точки расширения: `src/service/`, `src/client/`, `include/junq/envelope.h`,
`include/junq/cell.h`, `include/junq/onion.h` создаются на своих этапах,
не заранее пустыми.

## 5. Транспортный контракт v0

Транспорт — датаграммный, не потоковый. Это соответствует channel API jnet
и onion-ячейкам фиксированного размера.

```c
typedef struct junq_node_id { uint8_t bytes[32]; } junq_node_id;
typedef uint32_t junq_channel;

typedef struct junq_transport junq_transport;

typedef struct junq_transport_ops {
    junq_status (*send)(void *ctx, const junq_node_id *dst,
                        junq_channel channel,
                        const uint8_t *data, size_t len);
    junq_status (*set_recv)(void *ctx, junq_transport_recv_fn cb, void *cb_ctx);
    size_t      (*map_snapshot)(void *ctx, junq_map_entry *out, size_t max);
    junq_status (*poll)(void *ctx, uint64_t now_ms, unsigned budget);
    const junq_node_id *(*local_id)(void *ctx);
    void        (*destroy)(void *ctx);
} junq_transport_ops;
```

Правила:

- `send` только ставит в очередь, не блокирует цикл;
- `poll` продвигает входящие и таймеры, budget ограничивает работу за тик;
- callbacks синхронные, повторный вход в тот же объект запрещён и
  возвращает `JUNQ_ERR_BUSY`;
- `len` ограничен `JUNQ_MAX_DATAGRAM` (4096) — ячейка v0 помещается целиком;
- `JUNQ_ERR_NO_ROUTE` и `JUNQ_ERR_TIMEOUT` — штатные коды, не «panic»;
- `map_snapshot` возвращает число записей, не больше `max`, без silent
  truncation (вызывающий видит, что вернулось ровно `max`).

`junq_transport` — тонкая обёртка `{ const ops *; void *ctx; }`, чтобы ядро
не зависело от реализации.

### Loopback

`junq_loopback_net` — реестр до N (64) endpoint'ов в одном процессе.
У каждого endpoint:

- `node_id`;
- bounded FIFO входящих (64 датаграммы по 4096 байт);
- флаг «в poll» для защиты от реентера;
- набор map flags.

`send` копирует датаграмму в FIFO получателя. `poll` получателя отдаёт до
`budget` датаграмм. Если FIFO переполнен — `JUNQ_ERR_AGAIN`, датаграмма не
теряется молча. Loopback детерминирован: порядок FIFO, без потоков.

### jnet adapter (этап 3, заблокирован)

План: один `jnet_node` на `junq_transport_jnet`, `send_channel` на
`JUNQ_CHANNEL_CELL`, приём через `on_channel_message`, снимок через
`jnet_node_map_snapshot`, роли через `jnet_node_set_map_flags`. Отправка
конкретному `node_id`. Ошибки jnet отображаются в `junq_status`.
Реализация начнётся только после фактической проверки заголовков
`third_party/jnet/include/jnet`.

## 6. Роли

Флаги (битовая маска `uint32_t`):

| Флаг | Бит | Кто |
|---|---|---|
| `JUNQ_ROLE_CLIENT` | 0 | клиент |
| `JUNQ_ROLE_RELAY` | 1 | сервисная нода |
| `JUNQ_ROLE_STORAGE` | 2 | сервисная нода |
| `JUNQ_ROLE_BEACON` | 3 | сервисная нода |
| `JUNQ_ROLE_FEDERATION` | 4 | сервисная нода (descriptor) |

Правила валидации:

- клиент не может иметь `RELAY`, `STORAGE`, `BEACON`, `FEDERATION`;
- сервисная нода обязана иметь хотя бы одну сервисную роль;
- `RELAY` без `FEDERATION` допустим в v0 (минимальная нода);
- роль проверяется перед действием, а не только при старте.

## 7. Ячейка, конверт, onion (проект v0)

Конкретика, которую зафиксируем на этапах 5–6:

- `JUNQ_CELL_SIZE = 16384`; все DATA-ячейки одного размера. 4 KiB не
  хватает на hybrid KEM ct и hybrid envelope.
- Внешний заголовок: `version u8`, `type u8` (DATA/COVER/CONTROL),
  `flags u16`, `cell_id[16]`, `ttl u8`, `cipher_len u16`,
  `kem_ct[1120]`, MAC.
- Внутри слоя: `next_hop[32]`, `next_cell_id[16]`, `next_ttl u8`,
  `next_kem_ct[1120]`, `inner_len u16`, optional route ticket, inner,
  padding.
- Padding — случайные байты; реальная длина и тип только в шифрованном слое.
- Replay-окно по `cell_id` на каждом relay; TTL уменьшается на hop,
  `TTL=0` → drop + метрика.
- Envelope: version, type, flags, message_id[16], created_at,
  expires_at, kem_ct[1120], nonce, payload, hybrid signature. Sender и
  recipient id в открытом заголовке отсутствуют (v3); sender_key_id
  лежит внутри AEAD payload.
- Onion: 3 hop, stateless; X25519+ML-KEM-768 → HKDF-SHA256 →
  ChaCha20-Poly1305; Ed25519+ML-DSA-65 подпись; доменное разделение на
  каждый слой; constant-time MAC; zeroize.
- Маршрут строится по `node_id` сервисных нод, не по user id.
- Пользовательский адрес — отдельный identity key; в v0 хранится в
  contact-файле. Human-readable адрес — представление ключа, не новый
  trust-механизм.

Честные ограничения v0 (обязательно в README/доках):

- первый relay видит отправителя;
- размеры и время видны;
- глобальный наблюдатель не покрыт;
- circuit handshake с состоянием — позже.

## 8. Политика приватности

- `off` по умолчанию: без cover, без задержек, padding только до формата.
- `balanced` / `strong` — только явным конфигом.
- Cover — только явным включением.
- Receipts не включаются в `strong` по умолчанию.
- Метрики не содержат ключей, plaintext и идентификаторов содержимого.

## 9. Лимиты v0

| Константа | Значение | Смысл |
|---|---|---|
| `JUNQ_NODE_ID_SIZE` | 32 | id узла |
| `JUNQ_MAX_DATAGRAM` | 16384 | один channel payload |
| `JUNQ_CELL_SIZE` | 16384 | PQ-ячейка |
| `JUNQ_MAX_HOPS` | 8 | максимум hop'ов |
| `JUNQ_ONION_MAX_HOPS` | 3 | onion v0 |
| `JUNQ_MAX_PEERS` | 64 | peers на узел |
| `JUNQ_MAX_QUEUE` | 64 | входящая/исходящая очередь |
| `JUNQ_MAX_CONFIG_KEYS` | 64 | ключи конфига |
| `JUNQ_MAX_CONFIG_KEY` | 64 | длина ключа, включая NUL |
| `JUNQ_MAX_CONFIG_VALUE` | 256 | длина значения, включая NUL |
| `JUNQ_MAX_LOG_LINE` | 512 | строка лога |

Очереди и буферы не растут. Переполнение — явная ошибка.

## 10. Решения (дополнение к docs/10)

- **D11. Транспорт v0 — датаграммы.** Onion и ячейки не требуют потока;
  stream остаётся для файлов позже.
- **D12. Loopback — часть продукта, не тестовая подделка.** Тот же интерфейс,
  что у jnet; используется в интеграционных тестах и демо без сети.
- **D13. Ячейка 4096 байт.** Помещается в channel payload jnet и не требует
  фрагментации на уровне ядра.
- **D14. Stateless onion v0.** Состояние circuit и handshake откладываются;
  ограничения записываются честно.
- **D15. Роли — битовая маска с валидацией.** Клиент не получает
  relay-поведение даже при ошибке конфига.
- **D16. Конфиг — ограниченный key=value.** Без JSON/CBOR в v0; парсер
  покрывается тестами на лимиты.
- **D17. jnet-снапшот обязателен и read-only.** Без `third_party/jnet`
  этап 3 не начинается; обходных копий внутренностей jnet нет.

## 11. Этапы

| Этап | Содержание | Статус в этом проходе |
|---|---|---|
| 0 | CMake, C17, warnings-as-errors, каркас, ctest | делается |
| 1 | status, clock, buf, config + unit | делается |
| 2 | transport + loopback + integration | делается |
| 3 | jnet adapter, 2/3 узла, map snapshot | **сделано**: `test_jnet_transport` |
| 4 | роли, descriptor, подпись | роли сделаны; descriptor/подпись — дальше |
| 5 | envelope + cell + replay + fuzz | сделано, кроме fuzz |
| 6 | onion 3 hop | сделано на loopback; jnet demo — дальше |
| 7 | CLI и демо 3+2 | не сделано |

## 12. Файлы этого прохода

```text
CMakeLists.txt
cmake/junq_warnings.cmake
include/junq/junq.h
include/junq/status.h
include/junq/clock.h
include/junq/buf.h
include/junq/config.h
include/junq/node_id.h
include/junq/transport.h
include/junq/roles.h
include/junq/map.h
src/core/status.c
src/core/clock.c
src/core/buf.c
src/core/config.c
src/net/node_id.c
src/net/roles.c
src/transport/transport.c
src/transport/loopback.c
tools/junq_node.c
tools/junq_client.c
tools/junqctl.c
tests/test.h
tests/test_status.c
tests/test_clock.c
tests/test_buf.c
tests/test_config.c
tests/test_roles.c
tests/test_loopback.c
docs/14-network-core-plan.md
docs/15-jnet-gaps.md
```

## 13. Acceptance этого прохода

- `cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
  -DJUNQ_WARNINGS_AS_ERRORS=ON` проходит.
- `cmake --build build` без warnings.
- `ctest --test-dir build --output-on-failure` зелёный.
- Loopback: A отправляет B, B получает; A→B→C с пересылкой в callback;
  переполнение, oversize и повторный вход отклоняются.
- jnet: 3 узла A—B—C на loopback TCP, channel payload A→C через B, карта
  содержит A/B/C, повторный вход и лимиты отклоняются.
- Unit: лимиты buf/config, коды status, manual clock, роли.
- README: сборка, тесты, честный статус и ограничения.
- docs/15 фиксирует состояние gaps; docs/16 — план onion/seed/PoW.

## 14. Откладывается

- jnet adapter и 3-узловой путь (нужен снапшот).
- Подписанные descriptors и identity-файлы.
- Envelope/cell/onion и replay-окно.
- Cover, batching, задержки, метрики в проде.
- junqctl и полноценный CLI.
- Fuzz-таргеты (заготовки появятся вместе с парсерами).
