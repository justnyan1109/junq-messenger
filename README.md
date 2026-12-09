# junq-messenger (`junq`)

Отдельный проект: федеративный мессенджер поверх сети jnet. Не часть
`jnet`, но использует jnet как транспорт, identity, маршрутизацию и карту
сети.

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

Реализованы этапы 0–2 сетевого каркаса:

- библиотека `junq_core`: статусы, инъекция времени, буферы, конфиг,
  `node_id`, роли, снимок карты;
- транспортный интерфейс и loopback-адаптер с ограниченными очередями,
  защитой от реентера и явными ошибками (`NO_ROUTE`, `AGAIN`, `LIMIT`,
  `BUSY`);
- бинарники `junq-node`, `junq-client`, `junqctl` собираются и отвечают на
  `--version` / `--help` (сетевой функционал — на следующих этапах);
- unit- и integration-тесты, `ctest` зелёный.

Не реализовано в этом проходе: адаптер jnet, envelope/cell/onion,
3-hop демо. Причина — отсутствует вендорный снапшот `third_party/jnet`
(коммит `3d9b01b`). Это зафиксировано в
[`docs/15-jnet-gaps.md`](docs/15-jnet-gaps.md); план —
[`docs/14-network-core-plan.md`](docs/14-network-core-plan.md).

## Сборка и тесты

Linux / WSL:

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
`build/junqctl` (на Windows — с `.exe`). Демо из 3 сервисных нод и 2
клиентов появится на этапе 7; сейчас loopback-сеть проверяется
интеграционным тестом `test_loopback`.

## Ограничения

- Это не Tor и не Nym: анонимность уровня Tor не обещается.
- В onion v0 первый relay видит отправителя.
- Размеры и время отправки видны наблюдателю.
- Глобальный пассивный/активный наблюдатель не покрыт.
- Приватность по умолчанию `off`: без cover, батчинга и лишних задержек.
- jnet-адаптер не собран, пока нет read-only снапшота jnet.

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
