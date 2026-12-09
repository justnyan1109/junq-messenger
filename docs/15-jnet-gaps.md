# 15 — jnet gaps and blockers

Этот файл фиксирует всё, чего не хватает со стороны jnet или окружения.
Обходных путей нет: если API нет, он не изобретается в `junq`.

## G1. Вендорный снапшот отсутствует (blocker этапа 3)

**Что ожидалось:** `third_party/jnet` — read-only снапшот jnet, коммит
`3d9b01b`.

**Факт:** каталога `third_party/` в `C:\Users\just\junq-messenger` нет.
Проверка выполнена до кода.

**Следствие:**

- нельзя проверить фактический API в `third_party/jnet/include/jnet`;
- нельзя собрать `junq_transport_jnet`;
- нельзя выполнить acceptance этапа 3 (2 узла, A—B—C, map snapshot).

**Почему не обходим:**

- `C:\Users\just\jnet` явно запрещён к чтению и изменению заданием;
- копировать внутренности jnet в `junq` запрещено AGENTS.md;
- писать адаптер по памяти/документам без заголовков — значит гарантировать
  расхождение с реальным API.

**Минимальное решение:** положить снапшот jnet (`3d9b01b`) в
`third_party/jnet`, после чего:

1. проверить `include/jnet/node.h`, `include/jnet/identity_file.h`,
   `include/jnet/link.h`;
2. уточнить имя CMake-target (`jnet` или фактическое из
   `add_library(...)`);
3. реализовать `src/transport/jnet.c` и тесты этапа 3.

## G2. CMake-опции jnet не проверены

План использует:

```cmake
set(JNET_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(JNET_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(JNET_BUILD_NETSTACK OFF CACHE BOOL "" FORCE)
set(JNET_BUILD_FUZZERS OFF CACHE BOOL "" FORCE)
set(JNET_WARNINGS_AS_ERRORS ON CACHE BOOL "" FORCE)
```

Эти имена взяты из задания. Проверить их по `third_party/jnet/CMakeLists.txt`
можно только после G1. Если имена другие — поправить `CMakeLists.txt`, а не
патчить jnet.

## G3. Точные лимиты channel payload не проверены

Для ячейки 4096 байт нужно знать:

- `JNET_SESSION_MAX_PAYLOAD`;
- размер `NODE_CHANNEL_HEADER`;
- реальный предел `jnet_node_send_channel`.

Из docs/13 известно, что ячейка должна помещаться в
`JNET_SESSION_MAX_PAYLOAD - NODE_CHANNEL_HEADER`. Числа будут проверены по
заголовкам после G1. Если 4096 не помещается, `JUNQ_CELL_SIZE` уменьшается
до ближайшего допустимого значения, а решение фиксируется здесь.

## G4. API из docs/09 требует сверки

Список, который нужно подтвердить по факту:

- `jnet_node_send_channel` / `on_channel_message`;
- `jnet_node_send_channel_tracked` (receipt);
- `jnet_node_stream_*`;
- `jnet_node_map_snapshot` + map events;
- `jnet_node_send_path` / `send_path_tracked`;
- `jnet_node_has_route` + `JNET_ERR_NO_ROUTE`;
- `jnet_node_set_map_flags`;
- cover traffic и `path_delay_max_ms`.

До G1 статус: **не проверено**. Это не заявка на новый API, а чек-лист
сверки.

## G5. Git отсутствует в Windows PATH (решено через WSL)

`git` не найден в Windows PATH (ни в `C:\msys64\mingw64\bin`, ни в
`C:\msys64\usr\bin`), но доступен в WSL: `/usr/bin/git` 2.53.0.

Решение: репозиторий инициализирован и закоммичен через WSL. Для удобной
работы из Windows позже можно поставить Git for Windows или
`pacman -S git` в MSYS2. Это не gap jnet, а особенность окружения.

## G6. Clang не проверен

GCC проверен на Windows/MSYS2 (16.2) и Linux/WSL (15.2), включая
`-Werror` и ASan/UBSan. Clang в окружении отсутствует, поэтому требование
«без warnings на GCC и Clang» закрыто только для GCC. Нужен отдельный
прогон на машине с Clang.

## Что не является gap

- Нет TUN/SOCKS — так и задумано.
- Нет состояния circuit — stateless onion v0, осознанное ограничение.
- Нет cover/padding сверх формата по умолчанию — политика `off`.
