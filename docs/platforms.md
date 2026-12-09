# Платформы и уровни готовности

Build, локальный runtime, data path и продуктовый VPN-сценарий — отдельные уровни доказательств. Конфигурация CI или наличие target в rustup не означает проверенную поддержку.

| Профиль | Target / база | Проверено в текущем bootstrap | Следующая platform приёмка |
| --- | --- | --- | --- |
| Windows amd64 | x86_64-pc-windows-msvc | Rust 1.99.1, нативная debug-сборка, TUN через Wintun из обычного сеанса | Проверка выпуска, поведения с пользовательскими профилями и расхода ресурсов |
| Windows arm64 | aarch64-pc-windows-msvc | Настроена native CI matrix, не запущена | Build/link и runtime на устройстве, exact host/ABI, crypto capabilities |
| Linux amd64/arm64 | x86_64-unknown-linux-gnu / aarch64-unknown-linux-gnu | На amd64 в изолированном сетевом пространстве WSL подтверждены TCP/UDP через ядро Linux для IPv4 и IPv6 и пересоздание TUN при reload | Сборка и runtime на arm64, управляемые маршруты и DNS, замеры ресурсов |
| macOS amd64/arm64 | x86_64-apple-darwin / aarch64-apple-darwin | Общие тесты Apple Packet Flow и проверка C-заголовка в WSL | Нативная сборка, Developer ID и сетевой прогон встроенного Packet Tunnel |
| Android | `arm64-v8a`, `armeabi-v7a` (API 21), `x86_64` AVD (Android 15, API 35) | Release-сборки ARM на Rust 1.99.1 и NDK r30 с проверкой ABI, API и JNI-экспортов `startWithFd`, `isRunning` и `stop`. На AVD подтверждены TCP и UDP через TUN/`VpnService`, остановка и повторный запуск через JNI, переключение `leastPing` и сохранение открытого соединения. ARM64 JNI прошёл отдельный прогон TCP/UDP и перезапуска через NativeBridge. | Прогон на физическом ARM64-устройстве, замеры памяти и расхода батареи |
| iOS | Device/simulator ABI выбираются | C ABI принимает пакеты `NEPacketTunnelFlow` через ограниченную очередь | Подписанный Packet Tunnel, сетевой обмен на устройстве, lifecycle и battery/memory |
| Router/OpenWrt | ARM/MIPS/другие по устройству; glibc/musl и kernel ABI | Source-level upstream ARM/MIPS paths, own profile не принят | Устройство/ISA/атомики/CPU crypto/libc/kernel, storage/память, real traffic и reboot recovery |

Первый local gate относится к Windows amd64. Upstream README заявляет userspace WireGuard через GotaTun для Unix и TUN для Linux/Android/iOS. Не следует переносить эти утверждения на Windows TUN или объявлять macOS/Windows system VPN готовым по успешному proxy build. В исходном bootstrap протоколы и платформенный network stack сохранялись без изменений.

Обычные маршрутизируемые WireGuard и AmneziaWG на Windows используют userspace proxy. GotaTun или awgtun обрабатывают протокол, smoltcp обрабатывает IP внутри BlazeCore, а транспорт использует обычные UDP-сокеты. Для обычного WireGuard на Windows также доступен отдельный нативный профиль WireGuardNT с явно подготовленным оператором IP-адаптером. На Windows x64 подтверждены нативная сборка и TCP/UDP через SOCKS между двумя процессами BlazeCore для обоих протоколов. Для AmneziaWG дополнительно проверены несовпадающий профиль без перехода на Direct и запуск сервера после первой отправки клиента.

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

Исходный bootstrap Windows зафиксировал платформенные ошибки в проверках
сертификатов, NTP и SOCKS. [Описание ошибок и исправлений](development.md#сбои-windows-в-исходной-проверке-bootstrap)
сохраняет контекст для следующих проверок.

Системным VPN-сеансом управляют `VpnService` на Android и Packet Tunnel Provider
на iOS и macOS. BlazeCore владеет обработкой пакетов, ресурсами стека и
остановкой своей части сеанса. При смене внешней сети хост вызывает
`notifyNetworkChanged(handle)` через JNI или `blazecore_notify_network_changed(handle)`
через C ABI. Ядро обновляет состояние выбора выхода и пересоздаёт прокси-транспорт
WireGuard/AmneziaWG, сохраняя системный TUN и пакетный маршрутизатор.
Для macOS статическую библиотеку с C ABI
собирают с `--features ffi`. Нативная проверка macOS сверяет C-экспорты
Packet Tunnel и кладёт `libblazecore.a` и `blazecore.h` в один каталог
артефактов с контрольными суммами. Упаковка, подпись и запуск проверяются
при интеграции с системным провайдером. В WSL прошли 25 тестов общего FFI
и Packet Flow, включая передачу TCP/UDP по IPv4 и IPv6, замену сеанса
и освобождение контекста обратных вызовов.
[Проверка macOS](../.github/workflows/verify.yml) ·
[Сборки Android и iOS](../.github/workflows/mobile.yml)

В изолированном инструментальном тесте на Android 15 x86_64 прошла
последовательность `leastPing` A → B → резервный C → A и подтверждено отклонение
устаревшего поколения. Release ELF для этого прогона собран с NDK 27.2 под API 26. SHA-256 ELF
`318fbfe61ceb75912877ee1e53991c2e650116ae8bf2256bd2ec5cde11080ac4`,
SHA-256 APK `7c6a9146693f69052ccdb92b84452f3feddcff6563565f8a7f338dbc658131c4`.

Отдельный прогон UDP на Android 15 (API 35, x86_64 AVD) с тем же ELF
подтвердил через `VpnService` и TUN точный двусторонний обмен шестью
датаграммами размером от 32 до 1200 байт. Вызовы `VpnService.protect`
прошли успешно, а незащищённая контрольная датаграмма к адресу хоста
эмулятора не достигла UDP-сервера. После остановки ядра через JNI
подтверждены закрытие TUN-дескрипторов и удаление VPN.
SHA-256 UDP APK `d3830c7c793cabe6fc0b821346498cd11da37fb8d3463ca590db9163626f428d`.

На том же Android 15 (API 35, x86_64 AVD) подписанный APK с единственной
JNI-библиотекой ARM64 установился с `primaryCpuAbi=arm64-v8a` и запустился
через `libndk_translation.so`. Через `VpnService` и TUN проверены шесть точных
UDP-обменов и два TCP-обмена, включая TCP после перезапуска ядра через JNI.
Зафиксированы восемь успешных вызовов `VpnService.protect`, отсутствие
контрольных пакетов на сервере и очистка VPN и TUN-дескрипторов после остановки.
SHA-256 ARM64 ELF `3c60d2130a5f2b1759e3ed532bba36d6a0e5d65d3727a526f9e9d6f304dcd3e6`,
SHA-256 ARM64 APK `8e139de20bf4c550d2e6ad74c9ddbce557e25814fe5534b3e0731e04477331b6`.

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
