# 15 — jnet gaps and blockers

Этот файл фиксирует всё, чего не хватает со стороны jnet или окружения.
Обходных путей нет: если API нет, он не изобретается в `junq`.

## G1. Вендорный снапшот jnet — закрыт

**Было:** `third_party/jnet` отсутствовал.

**Сейчас:** jnet подключён как git submodule
`https://github.com/justnyan1109/jnet`, закреплён на коммите
`3d9b01b48faa6d64884a3f3a390898dc924c4727`. `git clone --recursive`
подтягивает его автоматически. Каталог read-only: изменения идут в
отдельный репозиторий jnet.

**Проверено:** `include/jnet/node.h`, `session.h`, `identity_file.h`,
`reactor.h`, `route.h`, `crypto.h`; CMake-target называется `jnet`
(`add_library(jnet ...)`).

## G2. CMake-опции jnet — закрыт

Фактические опции совпадают с планом:

```cmake
set(JNET_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(JNET_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(JNET_BUILD_NETSTACK OFF CACHE BOOL "" FORCE)
set(JNET_BUILD_FUZZERS OFF CACHE BOOL "" FORCE)
set(JNET_WARNINGS_AS_ERRORS ON CACHE BOOL "" FORCE)
```

Дополнительно отключён `JNET_USE_CCACHE`. `jnet` добавлен как
`add_subdirectory(... EXCLUDE_FROM_ALL)`.

## G3. Лимиты channel payload — закрыт

- `JNET_SESSION_MAX_PAYLOAD = 65000`;
- channel header внутри node — 6 байт;
- `jnet_node_send_channel` проверяет
  `len <= JNET_SESSION_MAX_PAYLOAD - NODE_CHANNEL_HEADER`.

Ячейка `JUNQ_CELL_SIZE = 4096` помещается без фрагментации на channel-слое.

## G4. Проверка API из docs/09 — закрыт для v0

Подтверждены и используются:

- `jnet_node_send_channel` / `on_channel_message`;
- `jnet_node_send_channel_tracked` (не используется в v0);
- `jnet_node_stream_*` (не используется в v0);
- `jnet_node_map_snapshot` + map events;
- `jnet_node_send_path` / `send_path_tracked` (не используется: onion
  forwarding идёт по `next_hop` через channel);
- `jnet_node_has_route` + `JNET_ERR_NO_ROUTE`;
- `jnet_node_set_map_flags`;
- cover traffic и `path_delay_max_ms` (по умолчанию выключены).

## G5. Git в Windows PATH — закрыт

`git` нет в Windows PATH, но есть в WSL (`/usr/bin/git` 2.53.0).
Репозиторий инициализирован и коммитится через WSL.

## G6. Clang — открыт

GCC проверен на Windows/MSYS2 (16.2) и Linux/WSL (15.2), включая
`-Werror` и ASan/UBSan. Clang в окружении отсутствует. Нужен отдельный
прогон на машине с Clang.

## G7. Seed/PoW API в jnet — gap нет

jnet не обязан знать про seed, PoW и onion. Это прикладной слой `junq`:
seed-сообщения идут по `JUNQ_CHANNEL_CONTROL`, PoW проверяется в `junq`.
Ничего в jnet для этого менять не нужно.

## Что не является gap

- Нет TUN/SOCKS — так и задумано.
- Нет состояния circuit — stateless onion v0, осознанное ограничение.
- Нет cover/padding сверх формата по умолчанию — политика `off`.
