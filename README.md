# junq-messenger (`junq`)

Отдельный проект: федеративный мессенджер поверх сети jnet. Не часть
`jnet`, но использует jnet как транспорт, identity, маршрутизацию и карту
сети.

> Это новый репозиторий (`junq`), созданный на базе старого
> `junq-messenger`; jnet закреплён на `v0.3.4`. Новые требования и план
> миграции: [`docs/17-target-and-plan.md`](docs/17-target-and-plan.md).

## Идея в одном абзаце

Клиенты и серверы федераций образуют overlay-сеть. Серверы хранят
зашифрованные сообщения в blind storage, участвуют в onion-маршрутах и
публикуют commit/reveal для общего PoW-сида с эпохами 10–15 секунд. Клиент
может отправлять сообщения напрямую (online) или через федерацию (offline),
не раскрывая содержимое и, по возможности, метаданные.

## Главное решение

Мессенджер **не должен быть жёстко привязан к jnet wire**. Ядро `junq`
работает через небольшой `junq_transport`-интерфейс:

- `junq_transport_jnet` — основной адаптер: прямой API jnet, без SOCKS/TUN;
  `JUNQ_TRANSPORT=tcp|udp|quic|tls` выбирает транспорт jnet-линков
  (по умолчанию `tcp`; `tls` — TLS 1.3 outer transport из jnet);
- `junq_transport_tcp` — dev/test адаптер;
- позже `quic`, `tor`, `local`.

jnet даёт:

- identity и подписи;
- E2E-сессии;
- маршрутизацию и multi-hop;
- карту сети (peers, coords, parent/root, path, latency);
- транспортные линки.

`junq` добавляет:

- федерации и их дескрипторы;
- blind storage;
- onion-маршруты;
- seed/PoW-эпохи;
- формат сообщений, конверты, группы;
- клиент и сервер федерации.

## Статус

Коротко: ядро, PQ onion, stateful circuit, сервисные узлы и клиент уже
работают в loopback и через jnet-транспорт. Полного CLI-демо, offline
storage и защиты от глобального наблюдателя пока нет.

### Что уже готово

**Транспорт и identity**

- `junq_transport`: loopback и jnet-адаптер, bounded queues, ошибки
  `NO_ROUTE`/`AGAIN`/`LIMIT`/`BUSY`;
- PQ identity: Ed25519+ML-DSA-65 и X25519+ML-KEM-768;
- jnet подключён как submodule `third_party/jnet`; линки и E2E-сессии
  jnet — hybrid PQ.

**Сообщения и onion**

- envelope v3, 10713 B: hybrid KEM, ChaCha20-Poly1305, hybrid подпись,
  padding, без sender/recipient id в открытом заголовке;
- sealed sender: `junq_envelope_open_any` находит отправителя по
  `sender_key_id` внутри AEAD;
- onion на 1–3 hop, ячейка 4/8/16 KiB, replay-окно, TTL;
- `junq_policy`: независимо выбираются onion KEM, E2E KEM, подпись,
  размер cell, размер plaintext и число hop'ов. Дефолт — hybrid PQ;
  `compact`/`ec` — явный выбор клиента.

**Seed и оплата маршрута**

- commit/reveal seed-генератор: эпохи по 15 s, порог, fallback;
- один Argon2id-тикет на 3-hop маршрут; params 0 для тестов, params 1 —
  64 MiB / t=10 / p=4 (~1.5 s на среднем телефоне);
- cover/data наблюдения подмешиваются в entropy pool через секретное
  сэмплирование (~1/8), control — полностью.

**Cover и batching**

- cover — валидные onion-ячейки того же размера; финальный узел их
  дропает (`cover_drops`);
- batching: real cells в bounded queue, отправка пачкой по interval и
  добивка cover до `batch_min`;
- при `cover_enabled` держится `batch_max <= batch_min`, чтобы за tick
  уходило ровно `batch_min` ячеек.

**Circuit**

- setup через 1–3 relay, один Argon2id, затем data/cover по `circuit_id`
  без per-cell KEM/PoW;
- onion-native `CIRCUIT_READY` ACK, close, signed hop admission;
- per-hop rekey без нового PoW: ACK от каждого hop, retry, плановая
  ротация;
- auto-reopen после неудачного rekey/истечения, backoff 2–60 s, token
  bucket, метрики в `junq_client_stats`.

**Сервисы и доверие**

- `junq_service` и `junq_client`;
- service descriptors: self-signed node/roles/sign/kem, direct + forwarded
  gossip по control-каналу;
- peer allow-list из конфига, dynamic TOFU/score trust с отзывом,
  export/import и ручным pin/revoke;
- descriptor-based admission: для проверки используется только direct
  descriptor.

**Тесты и инструменты**

- 21 тест, `ctest` зелёный;
- E2E A → R1 → R2 → R3 → B: relay пересылают ciphertext, получатель
  расшифровывает, неверный PoW и replay отклоняются;
- fuzz-цели: config, cell, envelope, descriptor, circuit, trust, onion;
- `test_jnet_transport`: 3 узла A—B—C на loopback TCP.

### Модули

| Путь | Что внутри |
| --- | --- |
| `src/core` | статусы, clock, buf, config, policy |
| `src/crypto` | identity, hybrid primitives |
| `src/onion` | envelope, cell, onion, replay |
| `src/beacon` | commit/reveal seed, Argon2id PoW |
| `src/net` | node id, роли, service descriptors |
| `src/transport` | интерфейс, loopback, jnet |
| `src/service` | сервисный узел, descriptor gossip, trust, circuit state |
| `src/client` | клиент, batching, cover, circuit open/send/rekey |
| `src/circuit` | wire-форматы circuit setup/data/rekey |
| `src/cover` | планировщик cover-ячеек |
| `tools` | `junq-node`, `junq-client` (сеть/BS), `junqctl` (CLI над локальным REST API) |
| `tests` | unit-тесты и полный loopback E2E |
| `fuzz` | libFuzzer/standalone цели для парсеров |

### Чего пока нет

- GUI/TUI и «одна кнопка» для демо; CLI уже есть, но ручной;
- blind storage, федерации и offline-доставка;
- persistent identity есть, persistent trust/TOFU — только export/import;
- группы, вложения, read receipts;
- защита от глобального наблюдателя по объёму/таймингу.

План и ограничения — [`docs/16-onion-pow-plan.md`](docs/16-onion-pow-plan.md);
jnet-сверка — [`docs/15-jnet-gaps.md`](docs/15-jnet-gaps.md).

## Быстрый старт

jnet подключён как git submodule. Клонируйте рекурсивно:

```sh
git clone --recursive https://github.com/justnyan1109/junq-messenger.git
cd junq-messenger
```

Если клонировали без `--recursive`:

```sh
git submodule update --init --recursive
```

Сборка одной командой:

```sh
./scripts/build.sh          # Linux / WSL / MSYS2 bash
```

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
```

Скрипты используют CMake presets `debug` / `release`: настраивают,
собирают и запускают `ctest`.

## Веб-интерфейс (Telegram-style MVP)

Локальный веб-UI в браузере с входом по PIN (Python 3, без внешних
зависимостей):

```sh
python3 tools/junq_web.py --port 8080 --data web-state.json
# открыть http://127.0.0.1:8080/
```

При первом входе задаётся PIN-код (4–8 цифр) и сохраняется в
`web-state.json` как PBKDF2-хеш; дальше вход выполняется по этому PIN.
В интерфейсе есть список чатов, переписка, детали доставки по клику на
сообщение, параметры отправки PoW / маршрута / Cover, светлая и тёмная темы.
Сейчас это веб-прототип с локальным демо-состоянием; подключение к
`junq-node`/blind storage — следующий шаг. Подробности:
[`docs/27-web-ui.md`](docs/27-web-ui.md), REST/SSE API —
[`docs/29-rest-api.md`](docs/29-rest-api.md).

## Требования

- CMake >= 3.21, Ninja, компилятор C17.
- OpenSSL >= 3.5 с включёнными ML-DSA-65 и ML-KEM-768. OpenSSL 4.x тоже
  подходит. Без PQ-провайдера identity/envelope не создаются.
- Windows: MSYS2 `mingw64`; Linux: GCC/Clang + OpenSSL dev.
- jnet подтягивается submodule; отдельно ставить не нужно.

## Сборка и тесты вручную

Linux / WSL:

```sh
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

Или без presets:

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DJUNQ_WARNINGS_AS_ERRORS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Windows / MSYS2 (PowerShell):

```powershell
$env:PATH = "C:\msys64\mingw64\bin;" + $env:PATH
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DJUNQ_WARNINGS_AS_ERRORS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

После сборки доступны `build/junq-node`, `build/junq-client`,
`build/junqctl` (на Windows — с `.exe`). Сеть проверяется тестами
`test_loopback` и `test_jnet_transport` (3 узла A—B—C на loopback TCP).
Полный onion/circuit сценарий — `test_e2e_onion`.

## Ручное демо через relay

Демо использует один relay (например, VPS) и два клиента: B принимает,
A отправляет. PoW на relay выключен (`--require-pow 0`), чтобы не
поднимать beacon; admission проверяется через `--trusted-entry`.

1. Инициализация identities (парольная фраза в env `JUNQ_PASS`):

```sh
export JUNQ_PASS='change-me'
junq-node   --init --dir relay --name relay
junq-node   --init --dir b     --name b
junq-client --init --dir a     --name a
```

`junq-node --init` печатает `node_id`, `sign_pk`, `kem_pk` и создаёт
`junq.pub` (публичный контакт).

2. Relay на VPS:

```sh
set -a; . ./env; set +a
junq-node --run --dir relay --listen 49731 --bind-any --name relay
```

3. B (локально, за NAT): подключается к relay и принимает сообщения.

```sh
set -a; . ./env; set +a
junq-node --run --dir b \
  --peer VPS_IP:49731 \
  --trusted-entry VPS_NODE_ID:relay/junq.pub \
  --contact a/junq.pub --name b
```

4. A отправляет B через relay (2 hop'а):

```sh
set -a; . ./env; set +a
junq-client --send --dir a --peer VPS_IP:49731 \
  --hop VPS_NODE_ID:relay/junq.pub \
  --hop B_NODE_ID:b/junq.pub \
  --to b/junq.pub --message "hello" --wait-ms 8000
```

B печатает `[b] message len=...: hello`. Если A стартовал слишком рано,
повторите отправку: jnet-сессия ещё не установилась.

### Интерактивный чат

Обе стороны могут запустить `--chat`: процесс одновременно принимает
сообщения и отправляет строки из stdin. Нужны `--trusted-entry` (relay,
который подписывает admission) и маршрут `[relay, peer]`.

Сторона A:

```sh
junq-client --chat --dir a --peer VPS_IP:49731 \
  --hop VPS_NODE_ID:relay/junq.pub \
  --hop B_NODE_ID:b/junq.pub \
  --to b/junq.pub \
  --trusted-entry VPS_NODE_ID:relay/junq.pub \
  --name a --peer-name b
```

Сторона B:

```sh
junq-client --chat --dir b --peer VPS_IP:49731 \
  --hop VPS_NODE_ID:relay/junq.pub \
  --hop A_NODE_ID:a/junq.pub \
  --to a/junq.pub \
  --trusted-entry VPS_NODE_ID:relay/junq.pub \
  --name b --peer-name a
```

- обычная строка отправляется собеседнику;
- `/status` — состояние circuit;
- `/help` — команды;
- `/quit` — выход.

Для скриптов есть `--chat --once --message "hi"`: дождаться circuit,
отправить одно сообщение и выйти.

Это демо-режим: trust в памяти, без descriptor gossip и beacon. Для
production нужен `--require-pow 1` и реальный seed.

## Fuzzing

```sh
cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DJUNQ_BUILD_FUZZERS=ON -DJUNQ_BUILD_TESTS=OFF -DJUNQ_BUILD_TOOLS=OFF
cmake --build build-fuzz
```

- Clang собирает libFuzzer-цели (`-fsanitize=fuzzer,address,undefined`).
- GCC собирает standalone smoke-исполняемые с ASan/UBSan: без аргументов
  прогоняют фиксированные/случайные входы, с аргументами — читают файлы.

Цели: `fuzz_config`, `fuzz_cell`, `fuzz_envelope`, `fuzz_descriptor`,
`fuzz_circuit`, `fuzz_trust`, `fuzz_onion`.

Начальный corpus генерируется `bash scripts/make_fuzz_corpus.sh` (каталог
`fuzz/corpus/` в git не входит). GitHub Actions workflow `fuzz.yml`
собирает OpenSSL 3.5.5 и clang libFuzzer и гоняет каждую цель по 60 s;
артефакты падений выгружаются в `fuzz-artifacts`.

## Ограничения

- Приоритет v0: hybrid PQ на jnet-линках и hybrid PQ для содержимого
  сообщений. Sender/recipient metadata и timing/volume пока не защищены
  полностью.
- Это не Tor и не Nym: анонимность уровня Tor не обещается.
- В onion v0 первый relay видит отправителя, финальный знает, что он
  финальный, а `cipher_len` выдаёт глубину.
- Нет circuit handshake и per-route circuit; jnet-линки постоянные, но
  onion-ячейки идут датаграммами.
- Stateless cover не платит Argon2id, поэтому входной relay может отличить
  его по отсутствию тикета; circuit cover идёт как обычная data-ячейка и
  этого недостатка не имеет.
- Circuit setup ACK теперь идёт onion-путём обратно к клиенту; прямой
  `CIRCUIT_READY` остался legacy fallback. Автоматического retry нет; при
  отсутствии ready нужно открыть circuit заново.
- Forwarded descriptors — discovery-only; admission требует direct
  descriptor или static trusted entry.
- Peer allow-list задаётся конфигом; dynamic trust — TOFU-пины, score,
  отзыв, export/import и ручной pin/revoke. Файловое хранение и атомарная
  запись остаются на стороне приложения. Sybil/staking/глобальная
  репутация пока не решены. Роли в descriptor self-asserted.
- Static `trusted_entry` остаётся fallback-конфигом.
- Envelope v3 скрывает sender/recipient id из открытого заголовка;
  sealed sender находит контакт по `sender_key_id` внутри AEAD, но это
  O(N) SHA-256 по списку (до 64) без индекса и с timing-утечкой подбора.
- Circuit живёт 60 s; close есть. `junq_circuit_rekey` вращает per-hop
  ключи без нового PoW; каждый hop возвращает onion ACK, клиент
  переключает ключи после ACK от всех hop. `junq_circuit_tick` делает
  retry, плановую ротацию и (при `junq_circuit_set_auto_reopen(1)`)
  переоткрывает circuit после неудачного rekey/истечения с новым
  ticket. Неудачные reopen используют backoff 2–60 s, потеря
  `CIRCUIT_READY` после reopen тоже повторяется с backoff, а число
  reopen ограничено token bucket (`reopen_burst`/`reopen_refill_ms`);
  счётчики в `junq_client_stats` (`reopens`, `reopen_failures`,
  `ready_timeouts`, `reopen_rate_limited`).
- При `cover_enabled` batching держит `batch_max <= batch_min`, чтобы за
  tick уходило ровно `batch_min` ячеек без всплесков от real-трафика.
- Публичный cover-шум смешивается в entropy pool beacon'а, но security
  root остаётся секретный random честного участника.
- Размеры и время отправки видны наблюдателю.
- Глобальный пассивный/активный наблюдатель не покрыт.
- Приватность по умолчанию `off`: без cover, батчинга и лишних задержек.
- Onion v0 stateless: receipts в `strong` отключены.
- Максимум сообщения в дефолтном `pq` — 6142 байта; в `compact`/`ec`
  меньше (зависит от cell/plaintext policy). Фрагментации нет.
- Дефолт: ячейка 16 KiB, 3 hop'а, ~48 KiB трафика на сообщение; клиент
  может явно выбрать 8/4 KiB и более дешёвый профиль.
- Искусственных задержек/batching/cover нет; Argon2id params 1 добавляет
  ~1.5 s на клиенте и ~1.5 s на входном relay на каждое сообщение.

## Порядок чтения

1. [`docs/00-brief.md`](docs/00-brief.md) — что строим и чего не строим.
2. [`docs/01-architecture.md`](docs/01-architecture.md) — слои и компоненты.
3. [`docs/09-jnet-integration.md`](docs/09-jnet-integration.md) — что нужно
   добавить в jnet (главный блокер).
4. [`docs/04-api.md`](docs/04-api.md) — предлагаемый C API.
5. [`docs/03-protocol.md`](docs/03-protocol.md) — формат сообщений, onion,
   blind storage, beacon.
6. [`docs/05-security.md`](docs/05-security.md) — модель угроз.
7. [`docs/07-roadmap.md`](docs/07-roadmap.md) — этапы и acceptance criteria.
8. [`docs/13-mixnet-policy.md`](docs/13-mixnet-policy.md) — padding, batching,
   cover и выбор маршрута.
9. [`docs/08-open-questions.md`](docs/08-open-questions.md) — что решить до
   кода.
10. [`docs/14-network-core-plan.md`](docs/14-network-core-plan.md) — план
    сетевого каркаса и принятые решения.
11. [`docs/15-jnet-gaps.md`](docs/15-jnet-gaps.md) — блокеры jnet и
    окружения.
12. [`AGENTS.md`](AGENTS.md) — правила для нового агента.
13. [`prompts/agent-kickoff.md`](prompts/agent-kickoff.md) — готовый промпт
    для новой вкладки.

## Non-goals на старте

- Совместимость с Yggdrasil/Matrix/Signal/Nostr по проводу.
- Полная анонимность уровня Tor.
- Мобильные клиенты и app store.
- Токен/платежи и экономика федераций.
- Групповые звонки и медиа.
- Собственная криптография.

## Лицензия

Пока не выбрана. Предложение: MPL-2.0, как у jnet, если проект остаётся
отдельным, но использует jnet-код.
