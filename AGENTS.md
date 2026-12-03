<!-- codebase-memory-mcp:start -->
# Codebase Knowledge Graph (codebase-memory-mcp)

This project uses codebase-memory-mcp to maintain a knowledge graph of the codebase.
ALWAYS prefer MCP graph tools over grep/glob/file-search for code discovery.

## Priority Order

1. `search_graph` — find functions, classes, routes, variables by pattern
2. `trace_path` — trace who calls a function or what it calls
3. `get_code_snippet` — read specific function/class source code
4. `query_graph` — run Cypher queries for complex patterns
5. `get_architecture` — high-level project summary

## When to fall back to grep/glob

- Searching for string literals, error messages, config values
- Searching non-code files (Dockerfiles, shell scripts, configs)
- When MCP tools return insufficient results

## Examples

- Find a handler with `search_graph(name_pattern=".*OrderHandler.*")`.
- Find callers with `trace_path(function_name="OrderHandler", direction="inbound")`.
- Read a definition with `get_code_snippet(qualified_name="pkg/orders.OrderHandler")`.
<!-- codebase-memory-mcp:end -->

## Границы проекта

- Индексируйте код приложения в `src` и `src-tauri/src`. Для исследования ядра обращайтесь к нужному upstream-снимку в `docs/stable` или `docs/testing`.
- Читайте журналы вне графа. Сначала определите путь активного EXE и время нужной сессии. Для растущего файла зафиксируйте размер среза. Перед передачей в поддержку удалите адреса, домены, пути процессов, ссылки профилей и конфиги.
- Перед проверкой конфигураций выполните `./scripts/check-release.ps1`. На Windows используйте `cargo test --manifest-path src-tauri/Cargo.toml --locked --lib` и `node --check` для обоих JS-файлов. Тестовые конфиги проверяются комплектными ядрами.

## Проверка на Windows VM

1. Возьмите снимок чистой Windows x64, тестовый профиль для каждого режима ядер и DNS-имя с контролируемой A-записью. Установите `VLESSOK_DNS_PROBE_NAME` до запуска EXE. Проверьте NSIS и MSI на отдельных снимках, состав каталогов `binaries` и повышенные права при запуске.
2. Сохраните исходные DNS-суффиксы и наличие, тип и значение `DisableSmartNameResolution` и `DisableParallelAandAAAA`. Подключите тестовый профиль, дождитесь `verified_dns`, отключите и сравните состояние. Повторите с уже заданными параметрами и с отказом записи одного параметра в VM. Сверьте диагностику этапа и отсутствие принадлежащего сессии TUN через `Get-NetAdapter -IncludeHidden`.
3. Запустите профиль на цепочке из двух ядер и в нативном режиме. Проверьте отмену во время запуска, занятый локальный порт, ошибку инициализации TUN и закрытие окна. Сверьте завершение принадлежащих сессии процессов и отсутствие временных конфигов.
4. Перед сном подтвердите успешный контрольный DNS-запрос. После пробуждения сопоставьте журнал System, потерю и восстановление маршрута, состояние деградации и первый успешный запрос по времени UTC, session ID и DNS ID. Проверьте переключение между интерфейсами, один эпизод восстановления и отсутствие параллельных запусков.
5. Проверьте раздельно выход одного ядра при работающей ОС и штатную перезагрузку Windows. При следующем запуске подтвердите восстановление DNS из журнала и повторное успешное подключение.
6. Проверьте холодный старт без сети, недоступность и повреждённый ответ источника списков, а также обновление во время подключения. Сверьте работу встроенных списков, сохранность кэша и диагностику обязательного списка.
