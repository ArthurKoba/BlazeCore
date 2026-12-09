# Разработка и проверки

## Toolchain и зависимости

Версия Rust закреплена в [rust-toolchain.toml](../rust-toolchain.toml): 1.99.1, rustfmt и Clippy. Manifest/lock и защищённые git patches сохраняются; Cargo-команды используют --locked. На Windows scripts выбирают explicit native MSVC toolchain независимо от глобального rustup GNU default-host. Инициализация не меняет глобальный default.

Bare cargo/rustc и IDE могут разрешать platform-neutral channel через глобальный GNU default-host и начать отдельный GNU sync. На Windows использовать scripts либо явную форму cargo +1.99.1-x86_64-pc-windows-msvc <команда>. В RustRover выбрать project toolchain <rustup-home>/toolchains/1.99.1-x86_64-pc-windows-msvc/bin; для ARM64 заменить x86_64 на aarch64. Это настройка конкретного проекта, а не изменение global default-host.

Нужны PowerShell 7, Git, rustup и platform C compiler/linker/SDK для native зависимостей. На новом checkout выполнить initialize.ps1 -InstallToolchain; без флага script требует уже установленный toolchain. Выбранные target sysroot и cross linker устанавливаются осознанно отдельно. Наличие rustup target само по себе не гарантирует сборку foreign platform.

Secrets и пользовательская конфигурация находятся вне tracked файлов; .env игнорируется. Приложению не требуется .env для текущего bootstrap, поэтому искусственный template с фиктивными параметрами не добавлен. Upstream examples используют локальные тестовые настройки.

## Локальный цикл

Во время разработки проверять изменённые области и непосредственно затронутое поведение, группировать изменения. Успешные проверки не повторяются без причины. Полный финальный набор выполняется один раз на интегрированной версии перед commit/итоговой передачей; независимые reviewers используют те же evidence.

Script [initialize.ps1](../downstream/scripts/initialize.ps1) устанавливает локальный core.hooksPath=.githooks. [pre-push](../.githooks/pre-push) запускает [verify.ps1](../downstream/scripts/verify.ps1); отсутствие pwsh/Rust или любой провал блокирует hook. На Unix executable bit обязателен; Git index текущего hook — 100755.

`pre-push` также выполняет `npm ci` и `npm run check` в `docs`, как в workflow
документации, и сверяет `include/blazecore.h` тем же
[скриптом](../downstream/scripts/verify-c-header.ps1), что и mobile workflow.
Подготовьте Node.js из `docs/.node-version`, npm и `cbindgen 0.29.4` в `PATH`.
Генератор устанавливается командой `cargo install cbindgen --version 0.29.4 --locked`.

Пробный запуск Git hook без публикации из корня репозитория в PowerShell.

    '' | git hook run pre-push -- origin

Полный набор проверок можно запустить напрямую из того же каталога.

    pwsh -NoProfile -File downstream/scripts/verify.ps1

[Архитектурная проверка](../downstream/scripts/architecture.ps1) запускается
перед Rust-проверками. Она требует `blazecore-domain` без зависимостей и
разрешает `blazecore-application` только обычные безусловные локальные
зависимости от domain и matching. `blazecore-matching` зависит от локального
domain, `aho-corasick`, `ipnetwork`, `regex` и `regex-automata`.
Gate проверяет направление внутренних зависимостей, точные объявленные
`features` и `uses_default_features` для каждой разрешённой зависимости
и отсутствие собственных features у внутренних crates. Проверка читает
объявления через `cargo metadata --no-deps`. При сборке Cargo объединяет
features общих зависимостей workspace. Например, корневой crate включает
`ipnetwork/serde` для собственных адаптеров.
Gate также проверяет исходники внутренних crates. OS drivers, concrete
runtime/protocol types, включение внешних исходников и неявные обращения к
часам в production отклоняются. `tests.rs` может задавать время и
использовать синхронизацию и task primitives для fake ports. Compiler
проверяет изоляцию crates. [Fixtures](../downstream/scripts/test-architecture.ps1)
проверяют source и dependency guards. Критерии переноса описаны
в [контракте миграции](clean-architecture.md).

Gate проверяет whitespace рабочего дерева, индекса, новых файлов и всего передаваемого диапазона коммитов. Затем запускает `cargo fmt --all -- --check`, `cargo check --workspace --all-targets --all-features --locked`, Clippy с проверкой upstream-исключений и тесты workspace с `--locked --features ffi`.

`cargo test` собирает необходимые для тестов бинарники, включая CLI для `process_contract`. Сборку и упаковку нативных debug-артефактов с FFI проверяет [GitHub Actions](../.github/workflows/verify.yml) отдельным этапом. Для ручного запуска CLI или использования FFI-библиотеки локально выполните `pwsh -NoProfile -File downstream/scripts/build.ps1`.

Штатный запуск использует до четырёх тестовых потоков, с учётом числа логических процессоров. Для диагностики можно повторить проверку с `verify.ps1 -TestThreads 1`. Скрипт выводит время этапа тестирования, включая компиляцию тестовых целей. Check и Clippy компилируют all-features. Для external/peer/privileged/stress сценариев действуют отдельные команды.

Safe native suite запускает lib/bin, объявленные default integration targets process_contract/rule_allocation/retention_allocation/matcher_invariants/rule_properties и doc tests с ffi. Это полный набор текущего локального bootstrap; kernel/privileged/внешние interop suites имеют отдельные стенды и не подменяются им.

Тест `tun::device::windows::acceptance::windows_tun_relays_tcp_and_udp_and_removes_its_adapter`
запускается отдельно через `cargo test --lib` с аргументами тестового раннера
`--ignored --exact` и полным именем теста. Нужен PowerShell с правами
администратора. Тест создаёт временный Wintun в тестовой подсети
`192.0.2.200/30`, проверяет TCP и UDP через локальные эхо-серверы и ждёт
удаления интерфейса после остановки стека.

Тест `desktop::windows::tests::managed_capture_installs_and_removes_a_specific_windows_route`
с теми же аргументами и правами проверяет установку и удаление одного хостового
маршрута из диапазона документации `198.51.100.0/24`.

Git pre-push передаёт refs через stdin: проверяются новые commits для каждого ref; удаление ref не добавляет новых commits в range check. CI передаёт BaseRevision из push/PR event; первоначальный/manual запуск использует закреплённую upstream базу. Проверка не сравнивает clean HEAD с ним же как доказательство всего range.

## Cognitive complexity и imported upstream

Порог нового/изменённого Rust — <=15. CLIPPY_CONF_DIR принудительно указывает на downstream/quality, cognitive_complexity включён через --force-warn; локальный allow attribute не скрывает диагностирование. Ошибки компиляции, некорректный JSON и отсутствие успешного build-finished отклоняются.

Метрика — cognitive_complexity закреплённого Clippy 1.99.1. Этот lint исключает функции с #[test] и видит только активные cfg; изменённые test-функции требуют отдельного review сложности, а platform-specific код — проверки на соответствующей CI-платформе. Локальная Windows проверка не является универсальным доказательством для всех Rust функций и ОС.

[complexity-baseline.json](../downstream/quality/complexity-baseline.json) содержит fingerprints всех 578 исходных upstream .rs на cce97a2c4c1c3bd0a07807f37a7caf3876c79110. SHA256 считается по UTF-8 bytes с нормализацией CRLF→LF для одинакового checkout Windows/Unix. Исключение complexity относится только к точно неизменённому исходному файлу. Изменение любой его функции снимает все exceptions файла; это сознательно более строгое правило, чем grandfathering отдельных функций. Новый файл не получает exemption, в том числе при совпадении пути только по регистру.

Native Windows upstream не проходит обычный -D warnings без baseline. Принудительная видимость шести уже обнаруженных категорий (dead_code, unused_variables, unused_imports, unused_mut, clippy::io_other_error, clippy::needless_update) выявила 285 primary source locations. [upstream-warnings.json](../downstream/quality/upstream-warnings.json) разрешает только наблюдённые code/path/line/message + исходный fingerprint. Новые сообщения, другие категории и изменённый исходный файл блокируются. Остальные warnings остаются -D warnings; blanket allow/cap-lints отсутствует.

Baseline не обновляется verify автоматически. Explicit capture scripts требуют принятую upstream HEAD и неизменённые Rust source/manifest/lock; обновление baseline — отдельный reviewed diff. Общий source manifest не означает, что Linux/macOS diagnostics уже выполнялись: не наблюдавшийся обычный warning там остановит gate.

[test-bootstrap.ps1](../downstream/scripts/test-bootstrap.ps1) — ограниченные fixtures вне upstream source: реальные Clippy scores 15/16, force-warn поверх allow, неизменённый/изменённый fingerprint, новый warning, malformed/missing/failed JSON stream и multiple primary spans/Windows paths. Это targeted проверка scripts, без повторного запуска продуктового Rust suite.

Для Unix-only FFI проверок из Windows используется тот же checkout в WSL,
без повторного clone и без переиспользования MSVC cache. Отдельный постоянный
Linux cache — `target/wsl-linux`; перед запуском его абсолютный путь проверяется
на принадлежность checkout. Cargo выполняется последовательно с Windows.
Эта проверка подтверждает только проверенные Unix FFI сценарии, а не Android/iOS
или весь Linux data path.

## CI и артефакты

[CI BlazeCore](../.github/workflows/verify.yml) вызывает тот же verify для Windows, Linux и macOS на amd64 и arm64. ExpectedHostTarget сверяет архитектуру с rustc. Успешные запуски на `master` сохраняют кеш скомпилированных зависимостей для каждой цели. Тесты собираются из текущих исходников, а последующая упаковка debug использует тот же `target`. [Проверка документации](../.github/workflows/docs.yml) собирает сайт и проверяет ссылки и примеры. Оба процесса используют `contents: read`.

[Сборка OCI](../.github/workflows/docker-publish.yml) проверяет образ в PR, публикует `:master` по ветке `master` и вызывается из [выпуска BlazeCore](../.github/workflows/build.yml) после публикации Stable. Оба Linux-образа (amd64 и arm64) проходят `check`, проверку проксирования и корректной остановки. Тег `stable-<версия>` создаётся после проверки аттестации digest, а `:latest` следует за последним выпуском Stable в GitHub. Для воспроизводимого развёртывания используйте digest OCI-индекса из итогов задачи выпуска.

[build.ps1](../downstream/scripts/build.ps1) поддерживает native или явный desktop target, debug либо -Release. В ignored downstream/artifacts/<target>/<profile> копируются binary/libs, LICENSE, THIRD_PARTY_NOTICES, licenses и SHA256SUMS. Сборка не означает runtime VPN readiness или выпуск.

Обычные debug-сборки и тесты используют `debug = 0` и `incremental = false`.
Для отладки с символами можно задать `CARGO_PROFILE_DEV_DEBUG=1` на время
отдельной сборки. Скрипты используют один актуальный комплект артефактов на
target и профиль. Они сначала собирают файлы и SHA256SUMS во временном слоте,
затем заменяют предыдущий комплект целиком. Устаревшие файлы удаляются вместе
с предыдущим комплектом. Ошибка сборки оставляет последний готовый комплект.

Сборка и тесты сохраняют Cargo-кеш. Cargo по своим отпечаткам пересобирает
изменившиеся пакеты и затронутые зависимости. Чтобы IDE, сборка и тесты
переиспользовали артефакты, используйте один `target` для данного checkout,
одинаковые toolchain, `--target` и набор features. Для обычной debug-сборки
и тестов workspace этот набор включает `ffi`. Другой checkout использует
свой `CARGO_TARGET_DIR`.

Для серии локальных правок используйте `cargo build-local` и
`cargo test-local`. Эти команды включают инкрементальную компиляцию debug-кода.
Передавайте в обе команды одинаковый `--target`, если он задан явно в IDE.
Первый запуск наполняет инкрементальный кэш. Для следующих правок используйте
те же команды и тот же `target`. Штатные команды проверки используют
профиль из `Cargo.toml`. `cargo test-local` продолжает проверку других тестовых
бинарников после ошибки.

Для полного локального списка падений используйте
`pwsh -NoProfile -File downstream/scripts/test-local-batch.ps1`. Нужен
[Nextest](https://nexte.st/docs/installation/pre-built-binaries/) в `PATH`.
На Windows скрипт также поддерживает локальный
`target/local-tools/nextest/cargo-nextest.exe`. Nextest запускает каждый тест
отдельным процессом и продолжает после сбоев. Полный запуск также выполняет
документационные тесты через Cargo. Оба этапа используют тот же инкрементальный
профиль и каталог Cargo.

После исправления всех падений передайте их одним фильтром Nextest,
например `-Filter 'test(=первый_тест) | test(=второй_тест)'`. Используйте
полные имена тестов из отчёта. Полный прогон повторяйте после успешной
целевой проверки.

## Проверенные свидетельства bootstrap

- Rust 1.99.1-x86_64-pc-windows-msvc установлен и выбран scripts; global default сохранён.
- PowerShell syntax проверен; eleven targeted fixture cases прошли, включая actual 15 PASS/16 reject.
- Native all-targets/all-features Clippy завершился успешно: 98 unchanged upstream complexity locations и 285 exact ordinary warning locations сопоставлены с baseline; source и Cargo manifest/lock не менялись.
- Реальный git hook run pre-push в дочернем окружении без rustc завершился exit 1; fail-closed доказан без сетевой публикации и без изменения tracked исходников.
- Итоговый реальный hook был запущен один раз после исправления bootstrap whitespace-проверки; pre-Rust попытки до этого не запускали suite. Format/check/Clippy прошли. Впервые выполненные 2302 library tests: 2291 passed, 3 failed, 8 ignored за 430.13s; Cargo exit 101, hook exit 1. Первая cold test compilation заняла 19m18s. После ошибки Cargo не выполнил последующие integration/doc targets; verify не дошёл до build. Повторного полного запуска и отключения упавших тестов нет.
- Отдельный native DEBUG build после failed hook прошёл с exit 0 за 7m13s: Windows amd64 executable, DLL и static library собраны; package содержит LICENSE/THIRD_PARTY_NOTICES/licenses и SHA256SUMS. Его успех не превращает hook в PASS. Release/performance/data-path проверки не выполнялись.
- Удалённый CI настроен, но в этом bootstrap не запускался. Фактическая platform readiness — в [platforms](platforms.md).

### Сбои Windows в исходной проверке bootstrap

| Тест | Фактическая ошибка и техническая оценка |
| --- | --- |
| config::validate::tests::test_recursive_certificate_embedding | serde_yaml SCANNER при разборе quoted scalar, line 5 column 16; panic tests.rs:1457. Fixture вставляет Windows path с backslashes в YAML double-quotes; это объясняет ошибку escaping. |
| ntp::tests::malformed_responses_never_produce_offsets | Case 2 ожидал IncorrectPayload, получил Protocol(Network), tests.rs:247. Oversized UDP datagram отвергается, но категория ошибки Windows отличается; [Winsock recv](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-recv) описывает WSAEMSGSIZE. |
| socks_handler::tests::wildcard_udp_replies_use_control_local_address_through_wrappers | OS 10061 ConnectionRefused на TCP control connect, socks_handler.rs:880, до запуска handler. По исходникам dual-stack fixture ожидает IPv4 через IPv6 listener без настройки Windows IPV6_V6ONLY; это согласуется с [Winsock dual-stack](https://learn.microsoft.com/en-us/windows/win32/winsock/dual-stack-sockets). До проверки SOCKS relay тест не дошёл. |

Эти сбои зафиксированы в исходной проверке bootstrap. Для переносимости
тест сериализует пути сертификатов, SOCKS-проверка явно выбирает режим
IPv6-сокета, а NTP приводит ошибку Winsock при усечении датаграммы к
`IncorrectPayload`. Общие тестовые утилиты используют системное устройство
для сброса вывода curl и отдельные сроки ожидания закрытия слушателя и
TLS-соединения.
