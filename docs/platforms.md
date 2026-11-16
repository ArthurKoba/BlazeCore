# Платформы и уровни готовности

Build, локальный runtime, data path и продуктовый VPN-сценарий — отдельные уровни доказательств. Конфигурация CI или наличие target в rustup не означает проверенную поддержку.

| Профиль | Target / база | Проверено в текущем bootstrap | Следующая platform приёмка |
| --- | --- | --- | --- |
| Windows amd64 | x86_64-pc-windows-msvc | Rust 1.99.1; all-targets/all-features Clippy/typecheck с точным upstream lint baseline; native DEBUG executable/DLL/static library build PASS; 2291 library tests passed, 3 failed, 8 ignored | Три upstream test blockers; последующие integration/doc targets не выполнены; CLI/data path/lifecycle и TUN/system proxy/DNS отдельно |
| Windows arm64 | aarch64-pc-windows-msvc | Настроена native CI matrix, не запущена | Build/link и runtime на устройстве, exact host/ABI, crypto capabilities |
| Linux amd64/arm64 | x86_64-unknown-linux-gnu / aarch64-unknown-linux-gnu | Upstream исходники/build paths; downstream native CI настроен, не запущен | Native tests/build, socket/TUN permissions/routes/DNS и ресурсы |
| macOS amd64/arm64 | x86_64-apple-darwin / aarch64-apple-darwin | Upstream build paths; downstream native CI настроен, не запущен | Native runtime, signing/entitlements при необходимости, network lifecycle |
| Android | Конкретные ABI/API level выбираются | JNI принимает дескриптор `VpnService`, ядро владеет копией | Сборка NDK и проверка на устройстве, lifecycle, socket protection, battery/memory |
| iOS | Device/simulator ABI выбираются | C ABI принимает пакеты `NEPacketTunnelFlow` через ограниченную очередь | Подписанный Packet Tunnel, сетевой обмен на устройстве, lifecycle и battery/memory |
| Router/OpenWrt | ARM/MIPS/другие по устройству; glibc/musl и kernel ABI | Source-level upstream ARM/MIPS paths, own profile не принят | Устройство/ISA/атомики/CPU crypto/libc/kernel, storage/память, real traffic и reboot recovery |

Первый local gate относится к Windows amd64. Upstream README заявляет userspace WireGuard через GotaTun для Unix и TUN для Linux/Android/iOS. Не следует переносить эти утверждения на Windows TUN или объявлять macOS/Windows system VPN готовым по успешному proxy build. В исходном bootstrap протоколы и платформенный network stack сохранялись без изменений.

WireGuard и AmneziaWG для Windows используют userspace proxy. GotaTun или awgtun обрабатывают протокол, smoltcp обрабатывает IP внутри BlazeCore, а транспорт использует обычные UDP-сокеты. На Windows x64 подтверждены нативная сборка и TCP/UDP через SOCKS между двумя процессами BlazeCore для обоих протоколов. Для AmneziaWG дополнительно проверены несовпадающий профиль без перехода на Direct и запуск сервера после первой отправки клиента.

В Windows ядро создаёт Wintun-адаптер с адресом из конфигурации. Режим
`auto_route` добавляет маршруты захвата и опциональный DNS собственного
адаптера, а исходящие сокеты привязывает к внешнему сетевому интерфейсу.
Приёмка реального сетевого обмена и установки маршрутов через Wintun требует
прогона с правами администратора.

Windows full-gate attempt завершился неуспешно: YAML certificate path fixture, NTP oversized UDP error classification и dual-stack TCP fixture для SOCKS. [Точные ошибки и границы выполнения](development.md) сохранены. Hook блокирует push; readiness тестов и deployment остаётся BLOCKED. Отдельная DEBUG сборка оценивается независимо от failed gate; release/performance validation не выполнялись.

Системным VPN-сеансом на мобильных платформах управляют `VpnService` и Packet
Tunnel Provider. BlazeCore владеет обработкой пакетов, ресурсами стека и
остановкой своей части сеанса. Упаковка AAR/XCFramework, разрешения и подпись
проверяются при интеграции с системным провайдером.

Cargo selective modules и resource budgets — ранняя цель для всех профилей. У desktop могут быть достаточны process/native adapters; выбор для mobile/роутеров определяется SDK, размером, энергией и background limits. Загружаемые modules — отдельное [исследование](research.md), mobile native code сначала включается в подписанную поставку.

Для каждого профиля приёмка фиксирует exact compiler/target/artifact revision, CPU/ABI/libc, тестовую нагрузку, RSS/allocations/CPU/wakeups/energy, cold start/reconnect и реальные network capabilities. Cross-build не заменяет эти runtime измерения.
