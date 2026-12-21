# 30. План развития после аудита (этапы A–D)

Статус: этап A выполнен (с оговоркой по PoW leaf-узлов, см. A3).

## Этап A — стабилизация и безопасность

- ✅ **A1. Read-only токены и локальная безопасность web.**
  - `GET /api/chats/<id>/messages`: браузерная сессия сбрасывает unread и
    отправляет read-квитанцию, Bearer `read` никогда не меняет состояние,
    Bearer `full` — только с `?mark_read=1`.
  - POST с чужим `Origin`/`Sec-Fetch-Site: cross-site` → `403 csrf_origin`.
  - Security-заголовки (`nosniff`, `X-Frame-Options: DENY`,
    `Referrer-Policy`, CSP, Permissions-Policy).
  - `web-state.json` и файлы профиля — `0600`, каталог профиля — `0700`.
  - Не-loopback bind требует `--allow-remote`.
- ✅ **A2. Стабильность и тесты.**
  - `test_blind_service` больше не зависит от случайной коллизии столбцов
    first-contact (salt подбирается с другим столбцом).
  - При старте web-сервера зависшие исходящие `junq`-сообщения в статусе
    `sent` переводятся в `failed` с этапом `Отправка прервана`.
  - `check_offline_messages()` сериализован single-flight lock'ом.
  - В репозиторий добавлены `tests/test_web_api.py` (API/security/rate/
    recovery, `WEB_API_OK`) и `tests/test_web_network.py` (worker,
    auto-route, PoW-биты, instant, ACK, `WEB_NETWORK_OK`).
  - `.github/workflows/ci.yml`: Linux build + `ctest` + Python security/
    network tests + ASan/UBSan job (fuzz остаётся в `fuzz.yml`).
- ✅ **A3. Политика relay.**
  - `junq-node --allow-instant 0|1` (по умолчанию 1); при `0` relay
    игнорирует instant-флаги и применяет обычную очередь задержки
    (`disable_instant` в `junq_service_config`), покрыто `test_forward_delay`.
  - Переменные `JUNQ_WEB_RATE_BURST`/`JUNQ_WEB_RATE_WINDOW_MS` для
    настройки rate-limit (используются тестами).
  - ⚠️ **Открытый пункт:** веб-worker `junq-node` публикует relay-роль и
    ходит через admission, а его `send_beacon` — локальный dev-beacon,
    поэтому route-ticket PoW не проверяется сетью для таких узлов.
    Требуется либо синхронизация leaf-узла с сетевым beacon/seed-history,
    либо явное разделение ролей leaf/relay и admission-PoW. До этого
    `--require-pow 1` проверяет onion-ячейки/CLI-клиентов, но не
    circuit-setup relay-роли.

## Этап B — ядро и сеть (следующий)

1. ✅ **PoW для leaf/worker**: leaf запрашивает у `trusted-entry` relay
   подписанный `JGS2` (epoch+seed, запрос `JGS1`, проверка гибридной
   подписи по `relay_identity`), обновляет каждые 5 с и передаёт seed в
   `junq_client` для route ticket; relay с `--require-pow 1` проверяет
   route-ticket и у relay-роль источника с тикетом; live-тест
   `test_web_network` с `--require-pow 1 --pow-min-bits 0
   --beacon-threshold 1` — доставка/ACK работают. ⏳ production-юниты
   включить на `--require-pow 1 --pow-min-bits 0` после проверки федерации.
2. **Cross-hour mailbox**: ✅ окно 1–6 часов (по умолчанию 6, настройка
   `hours` в UI/API; cap истории 1500 записей, ответ ~196 КБ) проверено на
   полной 6-часовой истории; ✅ first-contact cross-hour
   (`--first-contact-get --bs-hours 1..6`, `hours` в API/UI);
   ⏳ retention/очистка и окно >6 часов (нужна пагинация seed-истории).
3. **Seed-history/sync**: автозагрузка истории и/или официальное решение
   оставить sync ручным; периодический BS-global worker при необходимости.
4. **Доверие/ключи**: ✅ проверка `JQPUB1` при добавлении контакта,
   fingerprint собственного профиля и контакта (128-бит, SHA-256 domain
   separation) в API/UI; ⏳ несколько trusted entry/роли entry/downstream,
   TLS-пиннинг, импорт/экспорт/QR, ротация/отзыв ключей.
5. ✅ **`junqctl`**: рабочий CLI над REST (`status`, `send`, `events`,
   `doctor`, `metrics`) с `--url`/`--token`/`--cookie`, флагами
   `--instant`/`--cover`/`--pow-bits`/`--hops`; входит в `scripts/package.sh`
   и проверяется `tests/test_web_api.py`.

## Этап C — продукт и UX

- UI refresh: ✅ минималистичная светлая/тёмная палитра, вкладки настроек
  (Профиль/Сеть/Хранилище/Безопасность/API/Диагностика), компактный
  composer (PoW/Маршрут/Cover/Мгновенно), убраны нефункциональные кнопки,
  обновлены пузыри/поиск/модалки/мобильная раскладка.
- Онбординг: ✅ резервная копия профиля из UI/API
  (`POST /api/junq/profile/backup`, zip в `backups/`, `0600`);
  ⏳ импорт существующей identity/восстановление из копии, импорт
  контактов диалогом/QR.
- Отдельный demo-режим или скрытие демо-чатов.
- Вложения/чанки, ответы/редактирование/удаление, поиск по чату,
  уведомления; группы — после решения по sender keys.
- Расширенные метрики/doctor: PoW policy, latency, очереди, retention.

## Этап D — упаковка и релиз

- CI: Windows MSYS2 build + `ctest`, fuzz-артефакты, сборка пакетов.
- Кросс-упаковка Linux x86_64/arm64/riscv64 (Orange Pi), Windows zip.
- Версионирование, checksums/подписи, smoke-тест пакета.
- Актуализация `README.md`, `docs/07`, `docs/08`, `docs/26`, `docs/27`.
