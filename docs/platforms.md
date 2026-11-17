# Платформы и уровни готовности

Build, локальный runtime, data path и продуктовый VPN-сценарий — отдельные уровни доказательств. Конфигурация CI или наличие target в rustup не означает проверенную поддержку.

| Профиль | Target / база | Проверено в текущем bootstrap | Следующая platform приёмка |
| --- | --- | --- | --- |
| Windows amd64 | x86_64-pc-windows-msvc | Rust 1.99.1; all-targets/all-features Clippy/typecheck с точным upstream lint baseline; native DEBUG executable/DLL/static library build PASS; 2291 library tests passed, 3 failed, 8 ignored | Три upstream test blockers; последующие integration/doc targets не выполнены; CLI/data path/lifecycle и TUN/system proxy/DNS отдельно |
| Windows arm64 | aarch64-pc-windows-msvc | Настроена native CI matrix, не запущена | Build/link и runtime на устройстве, exact host/ABI, crypto capabilities |
| Linux amd64/arm64 | x86_64-unknown-linux-gnu / aarch64-unknown-linux-gnu | На amd64 в изолированном сетевом пространстве WSL подтверждены TCP/UDP через ядро Linux для IPv4 и IPv6 и пересоздание TUN при reload | Сборка и runtime на arm64, управляемые маршруты и DNS, замеры ресурсов |
| macOS amd64/arm64 | x86_64-apple-darwin / aarch64-apple-darwin | Upstream build paths; downstream native CI настроен, не запущен | Native runtime, signing/entitlements при необходимости, network lifecycle |
| Android | `arm64-v8a`, `armeabi-v7a`, API 21 | Release-сборки на Rust 1.99.1 и Android NDK r30. ELF подтверждает ABI и API. Обе библиотеки экспортируют JNI-входы `startWithFd`, `isRunning` и `stop`. | Обмен пакетами через `VpnService` на устройстве, socket protection, остановка, замеры памяти и расхода батареи |
| iOS | Device/simulator ABI выбираются | C ABI принимает пакеты `NEPacketTunnelFlow` через ограниченную очередь | Подписанный Packet Tunnel, сетевой обмен на устройстве, lifecycle и battery/memory |
| Router/OpenWrt | ARM/MIPS/другие по устройству; glibc/musl и kernel ABI | Source-level upstream ARM/MIPS paths, own profile не принят | Устройство/ISA/атомики/CPU crypto/libc/kernel, storage/память, real traffic и reboot recovery |

Первый local gate относится к Windows amd64. Upstream README заявляет userspace WireGuard через GotaTun для Unix и TUN для Linux/Android/iOS. Не следует переносить эти утверждения на Windows TUN или объявлять macOS/Windows system VPN готовым по успешному proxy build. В исходном bootstrap протоколы и платформенный network stack сохранялись без изменений.

WireGuard и AmneziaWG для Windows используют userspace proxy. GotaTun или awgtun обрабатывают протокол, smoltcp обрабатывает IP внутри BlazeCore, а транспорт использует обычные UDP-сокеты. На Windows x64 подтверждены нативная сборка и TCP/UDP через SOCKS между двумя процессами BlazeCore для обоих протоколов. Для AmneziaWG дополнительно проверены несовпадающий профиль без перехода на Direct и запуск сервера после первой отправки клиента.

[Linux TUN workflow](../.github/workflows/tun-kernel.yml) включает тесты
с интерфейсом ядра, управляемым захватом и восстановлением при сбое.
Локальное ядро WSL2 `6.6.87.2-microsoft-standard-WSL2` отклоняет выражение
`fib daddr type local` в таблице nftables `inet`. В `/proc/config.gz`
этого ядра `CONFIG_NFT_FIB_IPV4=m`, а `CONFIG_NFT_FIB_IPV6` отключён.
В WSL проверка останавливается до установки правил. На Ubuntu 24.04.5 amd64
с ядром `6.8.0-147-generic`, nftables 1.0.9 и systemd-resolved управляемый
захват, DNS, восстановление после сбоя и очистка прошли приёмку во всех
шести вариантах состояния IPv6. Проверка CLI также подтвердила, что
`check` и `--dry-run` не запускают очистку TUN. Тесты выполнялись в
локальной VM без внешнего сетевого интерфейса.

В Windows ядро создаёт Wintun-адаптер с адресом из конфигурации. Режим
`auto_route` добавляет маршруты захвата и опциональный DNS собственного
адаптера, а исходящие сокеты привязывает к внешнему сетевому интерфейсу.
Для прямого запуска Wintun и настройки маршрутов процессу нужны повышенные
права. Установленная служба выполняет эти операции для обычного процесса ядра.
На Windows amd64 из обычного сеанса проверены TCP и UDP через Wintun,
повторный запуск ядра и очистка после штатной и аварийной остановки.

Windows full-gate attempt завершился неуспешно: YAML certificate path fixture, NTP oversized UDP error classification и dual-stack TCP fixture для SOCKS. [Точные ошибки и границы выполнения](development.md) сохранены. Hook блокирует push; readiness тестов и deployment остаётся BLOCKED. Отдельная DEBUG сборка оценивается независимо от failed gate; release/performance validation не выполнялись.

Системным VPN-сеансом на мобильных платформах управляют `VpnService` и Packet
Tunnel Provider. BlazeCore владеет обработкой пакетов, ресурсами стека и
остановкой своей части сеанса. [Workflow мобильной сборки](../.github/workflows/mobile.yml)
проверяет нативные библиотеки обеих платформ и C-заголовок. Упаковка
AAR/XCFramework, разрешения и подпись
проверяются при интеграции с системным провайдером.

Cargo selective modules и resource budgets — ранняя цель для всех профилей. У desktop могут быть достаточны process/native adapters; выбор для mobile/роутеров определяется SDK, размером, энергией и background limits. Загружаемые modules — отдельное [исследование](research.md), mobile native code сначала включается в подписанную поставку.

Для каждого профиля приёмка фиксирует exact compiler/target/artifact revision, CPU/ABI/libc, тестовую нагрузку, RSS/allocations/CPU/wakeups/energy, cold start/reconnect и реальные network capabilities. Cross-build не заменяет эти runtime измерения.

## Windows TUN service

Один раз поместите проверенные `blazecore.exe` и `wintun.dll` в каталог
`%ProgramFiles%\BlazeCore` с записью только для администраторов. Узнайте SID
пользователя, который будет запускать VPN, командой `whoami /user` из его
сеанса. Запустите `install-windows-tun.ps1` из комплекта Windows в PowerShell
7 с правами администратора.

```powershell
.\install-windows-tun.ps1 -OperatorSid 'S-1-5-21-...'
```

Для другого защищённого каталога внутри Program Files передайте
`-InstallDirectory`. Повторный запуск с тем же SID и путём проверяет
регистрацию и запускает остановленную службу. Чтобы сменить каталог или
пользователя, сначала остановите и удалите старую службу.

Разрешённый пользователь запускает `blazecore.exe <файл-конфигурации>`
из обычного сеанса. Профиль с `auto_route: true` автоматически подключается
к службе. Процесс ядра продолжает владеть TCP/UDP-обработкой и выбором
исходящей цепочки. Если служба не зарегистрирована, обычный процесс
завершится с сообщением об установке `BlazeCoreTun`. Для приёмки
проверьте TCP и UDP через адаптер, отсутствие
повторного UAC, готовность маршрутов до сообщения `Servers ready` и их
удаление после остановки или аварийного завершения процесса ядра.

Для повторных прогонов на Windows amd64 оставьте службу установленной.
Из корня checkout в обычном терминале того же пользователя запустите
оба сценария одной командой.

```powershell
.\.github\scripts\windows-tun-acceptance.ps1 -UseInstalledService
```

Скрипт собирает ядро и тесты из текущего checkout и подключается к уже
запущенной службе без UAC. Первый сценарий проверяет обмен TCP и UDP через
Wintun и очистку после отключения. Второй дважды запускает CLI ядра,
проверяет маршрут при сообщении `Servers ready` и ждёт очистки после
аварийного завершения. Оба сценария используют адреса документационных
диапазонов.

При правках ядра и тестов используйте тот же экземпляр службы, пока он
совместим с текущим протоколом обмена. Если изменился код самой службы,
драйвер или протокол обмена, обновите установленные файлы в Program Files
с правами администратора или проверьте свежую сборку в CI.

[Windows TUN service acceptance](../.github/workflows/windows-tun.yml)
запускает эти проверки вручную на Windows amd64. Стенд временно регистрирует
службу, запускает тесты с обычной локальной учётной записью и удаляет
выделенные для них ресурсы по завершении.
