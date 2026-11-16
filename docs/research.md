# Исследования и границы доказанности

Факты ниже проверены по первичным источникам 11 ноября 2026 года. Выбор зависимости или архитектуры требует отдельного решения; ссылки на кандидатов не означают их включения в Cargo.

## Исходная база

[cfal/shoes](https://github.com/cfal/shoes/tree/cce97a2c4c1c3bd0a07807f37a7caf3876c79110) закреплён на cce97a2c4c1c3bd0a07807f37a7caf3876c79110: package 0.3.7, edition 2024, rust-version 1.99.1. [Cargo.toml](../Cargo.toml), [Cargo.lock](../Cargo.lock), [README](../README.md) и [DEPENDENCIES](../DEPENDENCIES.md) — владельцы текущего состава.

README Shoes перечисляет HTTP(S), SOCKS5, VMess AEAD, VLESS, Shadowsocks, Trojan, Snell v3, Hysteria2, TUIC v5, AnyTLS, NaiveProxy, а также TLS, WebSocket, XHTTP, Reality, Vision, цепочки прокси, правила маршрутизации и группы выходов. Перечень отражает возможности исходников Shoes. Результаты испытаний BlazeCore указаны в [статусе платформ](platforms.md).

WireGuard через GotaTun заявлен для Unix; это не подтверждает AWG или Windows TUN. TUN/FFI и mobile binding уже присутствуют в upstream, но приложение, системные разрешения и подпись остаются обязанностью интегратора. Результаты сборки и runtime приведены отдельно в [platforms](platforms.md).

Cargo publish=false намеренно сохраняет fork patches: Cargo убирает patches при crates.io packaging, а patches транзитивной git dependency не заменяют настройки consumer workspace. Вариант встраивания Rust crate требует отдельного consumer patch/lock contract; готовый drop-in Cargo dependency здесь не обещается.

## Реестр решений

| Вопрос | Проверенные факты / первичный источник | Варианты и decision gate |
| --- | --- | --- |
| Какая версия AWG актуальна? | Официальная [документация AmneziaWG](https://docs.amnezia.org/documentation/amnezia-wg/) описывает 3.1; версия Amnezia app — другой номер | Зафиксировать wire compatibility и проверять client/server interop на выбранной версии |
| Rust implementation AWG | Для AmneziaWG 3.1 выбран [vendored awgtun 0.12.0](../vendor/awgtun/BLAZECORE-PATCHES.md), 738ce7e26b520dd621571e913a53bdc9795fc2f5, BSD-3-Clause | Клиент и сервер используют [профиль AWG 3.1](amneziawg.md). Проверки обеих ролей используют Rust-peer. Совместимость с официальными реализациями требует отдельных проверок |
| Собственный MIT core | BlazeCore MIT; [THIRD_PARTY_NOTICES](../THIRD_PARTY_NOTICES.md) и [licenses](../licenses/) сохраняют чужие обязательства; Unix GotaTun MPL-2.0 | Свой код MIT не перелицензирует зависимости; binary/static/dynamic distribution проходит notice/source audit |
| DPI reuse | [zapret](https://github.com/bol-van/zapret/blob/master/docs/LICENSE.txt) и [zapret2](https://github.com/bol-van/zapret2/blob/master/docs/LICENSE.txt) MIT; [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI/blob/master/LICENSE) Apache-2.0 | Проверить конкретные заимствуемые компоненты, notices, зависимости и platform interception; совместимое OSS reuse допустимо |
| Загружаемые модули | [Rust ABI](https://doc.rust-lang.org/reference/items/external-blocks.html#abi) не предоставляет стабильность прямого Rust plugin ABI | Cargo features сначала; позднее versioned C ABI/opaque handles, IPC или sandbox после allocator/panic/trust/rollback/resource design |
| iOS native delivery | [Apple 2.5.2](https://developer.apple.com/app-store/review/guidelines/) ограничивает загрузку/исполнение кода, меняющего функции приложения | Native modules включать в подписанную доставку; допустимость иных механизмов исследовать отдельно |
| Android native delivery | [Google Play policy](https://support.google.com/googleplay/android-developer/answer/16559646?hl=en) ограничивает executable dex/JAR/.so downloads вне Play | Store-managed [Play Feature Delivery](https://developer.android.com/guide/playcore/feature-delivery/on-demand) — отдельный вариант; arbitrary downloaded .so не обещается |
| OTel Rust maturity | [OpenTelemetry Rust](https://opentelemetry.io/docs/languages/rust/): logs/metrics stable, traces beta на дату проверки | Стабильный внутренний facade, bounded instrumentation; pin SDK/exporters при выборе и отдельно оценить traces API |
| VPN telemetry на Apple | [Apple 5.4](https://developer.apple.com/app-store/review/guidelines/) задаёт специальные правила VPN и передачи данных | Consent необходим, но не снимает store restrictions; локальная диагностика/редактируемый пользовательский export, собственный service vs third-party analytics рассматриваются отдельно |
| Скопированный конфиг | Статический private key можно повторно использовать на другом устройстве | Server admission/per-device enrollment, leases и revocation; hardware binding/attestation и обе стороны protocol extension требуют threat-model решения |
| Численные resource budgets | Rust или число протоколов сами по себе не доказывают экономичность | После M1 установить лимиты RSS/allocations/wakeups/energy/GB и сравнимые workloads по профилям |
| Router/OpenWrt | Upstream имеет Linux ARM/MIPS build paths, но ABI/CPU/kernel зависят от конкретной прошивки | Выбрать devices/ABI/libc/crypto capabilities; binary cross-build не заменяет runtime и memory evidence |
| CI architectures | [GitHub runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) предоставляет native amd64/arm64 labels | Матрица настроена отдельно от результатов; не считать непройденный CI доказанной поддержкой |
| YouTube prewarm | Идея пользователя — уменьшить задержку несколькими ограниченными preconnections | Исследовать применимость TLS/HTTP2/QUIC и время first useful byte; принять только при ограниченном energy/traffic budget |

## Открытые решения перед реализацией

Нужны конкретные target devices и допустимые бюджеты, benchmark workloads, первый client/core integration contract, формат протокольного graph, модель доверия Device/Session, AWG compatibility policy, правила хранения strategy history, допустимые telemetry categories и политика внешнего обмена.

Для dynamic modules требуется доказать реальную пользу по размеру/обновлению по сравнению с Cargo features; для mobile delivery — допустимость конкретного механизма. Для DPI нужны capabilities каждой ОС и воспроизводимый стенд. Успешная локальная proxy-сборка не закрывает эти решения.
