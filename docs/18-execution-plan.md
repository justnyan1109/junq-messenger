# 18 — План следующих работ

## Где мы сейчас

Готовы базовые протоколы:

- jnet `v0.3.4` как транспорт (submodule), без TUN/SOCKS.
- Полная карта сервисных нод: descriptor v2 (`seq`), mesh gossip, snapshot API,
  клиентский map-запрос (`JMR1` и защищённый PoW `JMP2`).
- Полная mesh-сеть сервисных нод: постоянный трафик фиксированными ячейками,
  cover-заполнение, очередь смешивания для `CELL` и `CIRCUIT`.
- Onion/circuit: fixed-size ячейки, circuit setup/data/rekey/reopen, padding
  setup-ячеек до `cell_size` на каждом хопе.
- Случайная per-hop задержка пересылки 1000–3000 мс (конфигурируемая).
- Beacon 15 с: commit/reveal с hybrid-подписями Ed25519+ML-DSA-65, порог,
  без предсказуемого fallback, публичная проверка seed.
- Argon2id-only PoW: route ticket на маршрут, anti-Sybil профили
  `CONTROL`/`ADMISSION`, rate-limit и кэш проверок на входной ноде.
- Выбор маршрута из live-карты сервисных нод (`junq_service_select_route`).
- Проверено локально, на riscv64 Orange Pi и на VPS (OpenSSL 3.5.10 из
  `/opt/openssl`); live-тест 3 хопа ноутбук → Orange Pi → VPS проходит,
  beacon-раунд на всех нодах совпадает (`fallback=0`).

## Что ещё не готово для реального приложения

Это не блокирует старт blind storage, но должно быть закрыто по ходу:

0. **Топология/роутинг сервисных нод**: нужна автоматическая постройка
   реальной transport-mesh из клеток 3/4/5 соседей (не логическое кольцо
   поверх jnet). Сервисные ноды знают полную карту, измеряют ping/RTT
   кандидатов и сами добавляют/удаляют прямые jnet-ссылки, выбирая
   ближайших соседей с гистерезисом и защитой связности; постоянный трафик
   идёт только по этим реальным соседям. Клиенты в mesh не входят — они
   подключаются к выбранным сервисным нодам по их опубликованным endpoint.
   Для этого нужны: endpoint в подписанном descriptor/записи, ping/pong и
   latency-таблица, API динамического add/remove/list direct peers в
   jnet-адаптере и mesh-менеджер клеток. Ironwood (включая копию
   `ironwood_mesh`) оставляем как отдельный legacy/fallback backend; для
   клеточной сети добавлен свой link-state backend `mesh` в jnet
   (link-state advertisements по прямым соседям, Dijkstra по стоимости
   линков, next-hop forwarding, без root/parent). Уже добавлены descriptor
   v3 с endpoint, ping/pong RTT, dynamic peer API и авто-выбор соседей по
   RTT в junq_mesh. Осталось: подписывать LSA/защитить их от подмены,
   добавить hysteresis/защиту связности при выборе клеток и проверить
   auto-peer mesh на нескольких реальных хостах с `--advertise`.
1. **Клиентское подключение к сети**: CLI-клиент пока использует локальный
   dev-beacon и ручной `--hop`; узлы запускаются с `require_pow=0`.
   Нужно: получать/проверять сетевой seed, выбирать маршрут по карте,
   включать production Argon2id-профиль (после калибровки на телефоне).
2. **Кворум-сертификаты beacon**: сообщения подписаны по отдельности, но
   пока нет экспортируемого/проверяемого сертификата раунда для внешнего
   аудита; нет постоянного хранения chain/seed и обработки late-join.
3. **Маршрутизация**: выбор сейчас равномерно случаен среди relay-нод;
   нет метаданных оператора и учёта latency; нет политики исключения
   одинаковых операторов.
4. **Storage-слой**: blind storage ещё не спроектирован и не реализован.

## Предлагаемый план

### M1 — Blind storage v0: спецификация и модель угроз

- Зафиксировать `docs/19-blind-storage-spec.md`:
  - что храним: непрозрачные E2E-зашифрованные envelope/blob фиксированного
    размера; сервисная нода не видит получателя, отправителя и содержимое;
  - `storage_id = H("junq-storage-id-v1" || recipient_public_key || epoch || message_id)`
    (или эквивалент), retrieval capability отдельно от адреса;
  - запись только на ноды с ролью `JUNQ_ROLE_STORAGE`, репликация на R
    различных нод, TTL, квоты, лимит размера, anti-Sybil PoW/депозит на
    запись, защита от переполнения и амплификации;
  - одноразовый/ограниченный fetch-token или простой capability-сеcret,
    чтобы нода не могла связать запись и чтение;
  - поведение при частичной недоступности, гонках TTL и удалении.
- Явно решить: in-memory + disk backend v0, формат хранения на диске,
  максимальный размер blob, число реплик R, TTL по умолчанию.

### M2 — Storage core и API `junq`

- Новый модуль `include/junq/storage.h`, `src/storage/storage.c`:
  - blind blob header, `storage_id`, capability, expiry, фиксированный padding;
  - backend (сначала память + файловый каталог), квоты, LRU/GC;
  - операции `store_put/store_get/store_delete` с проверкой владения
    capability и лимитов;
  - интеграция с `JUNQ_ROLE_STORAGE`: обработка storage-запросов через
    onion/circuit control-envelope поверх mesh.
- Unit-тесты: roundtrip, истечение TTL, неверный capability, переполнение
  квот, репликация, повреждённый/чужой blob, память/диск.

### M3 — Клиентский offline-сценарий

- API клиента: `junq_client_store_blob(route, recipient_pub, blob)` и
  `junq_client_fetch_blob(route, storage_hint/capability)`.
- Выбор R storage-нод из полной карты (distinct, role STORAGE, не self,
  разные операторы по мере появления метаданных).
- E2E-тесты: отправитель кладёт зашифрованное сообщение на R нод, получатель
  позже забирает через другой маршрут; storage-ноды не могут открыть
  содержимое и не знают получателя; проверка квот/PoW/TTL.
- Live-тест на ноутбуке + Orange Pi + VPS.

### M4 — Production-обвязка клиента и узлов

- `junq-node`: флаги роли (`--role relay,storage,beacon`), `--require-pow`,
  профиль `params_id`, порог beacon, каталог storage, stats по storage.
- `junq-client`: сетевой beacon seed, автоматический выбор маршрута по
  `junq_service_select_route`, map-запрос с `JMP2`, offline store/fetch.
- Калибровка Argon2id production-профиля на телефоне (цель 1–2 с) и
  фиксация `params_id`; anti-Sybil PoW на запись в storage.
- Опционально: метаданные оператора/latency в descriptor и route selection.

### M5 — Hardening и приёмка

- Тесты на отрицательные сценарии: Sybil-ноды, переполнение storage,
  replay, TTL-границы, недоступность реплик, clock skew.
- Fuzz storage/blob parser, ASan/UBSan/TSan прогоны.
- Метрики: очереди, дропы, задержки, storage hit/miss, PoW reject.
- Документация CLI и протокола; повторный live-тест на всех трёх хостах.
- CI: локальные тесты + отдельный job сборки с OpenSSL 3.5 / liboqs.

## Ближайший шаг

Так как транспорт, mesh, onion/circuit, beacon и PoW-каркас уже работают,
переходим к **blind storage**: сначала M1 (спецификация v0 и фиксация
параметров), затем M2 (core + unit-тесты) и M3 (offline e2e). Параллельно
в M3/M4 подтягиваем минимальную клиентскую обвязку (сетевой seed, авто-маршрут,
PoW-профиль), без которых storage-сценарий не проверить на реальной сети.
