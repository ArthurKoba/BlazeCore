# BlazeCore

BlazeCore — самостоятельное VPN-ядро на Rust в [ArthurKoba/BlazeCore](https://github.com/ArthurKoba/BlazeCore). Оно создано на базе [Shoes](https://github.com/cfal/shoes) Алекса Лау, ревизия `cce97a2c4c1c3bd0a07807f37a7caf3876c79110`, версия 0.3.7. Код ядра распространяется по [MIT](../LICENSE).

[Идея и карта требований](../docs/vision.md) описывают систему из ядра и отдельного клиента. В [архитектуре](../docs/architecture.md) описаны границы компонентов, в [платформах](../docs/platforms.md) — проверенные возможности, в [разработке](../docs/development.md) — сборка и локальные проверки.

## Подготовка checkout

Требуются Git, PowerShell 7, rustup и системные средства сборки выбранной платформы. Скрипты используют закреплённый Rust; на Windows явно выбирается MSVC, независимо от глобального GNU default-host. Глобальная toolchain не меняется.

    git clone https://github.com/ArthurKoba/BlazeCore.git blazecore
    Set-Location blazecore
    pwsh -NoProfile -File downstream/scripts/initialize.ps1 -InstallToolchain

Инициализация включает tracked pre-push. Во время разработки запускать проверки затронутой области; полный gate перед финальной передачей выполняется один раз через реальный hook. Точные команды, границы тестов и fail-closed поведение описаны в [development](../docs/development.md).

Для сборки native debug-артефактов:

    pwsh -NoProfile -File downstream/scripts/build.ps1

Release-сборка добавляет -Release, явный target — -Target <Rust target>. Необходимые sysroot, SDK и linker должны быть установлены отдельно. Бинарники, библиотеки, лицензии и SHA256SUMS сохраняются в ignored downstream/artifacts/<target>/<profile>/. Это сборочные артефакты; выпуск и deployment требуют отдельной приёмки.

Build не добавляет binary в PATH. Пример проверки локального loopback-config построенным Windows amd64 debug binary из корня checkout:

    .\downstream\artifacts\x86_64-pc-windows-msvc\debug\blazecore.exe check examples/quickstart_socks.yaml

После успешной валидации тот же binary запускается с examples/quickstart_socks.yaml без подкоманды check; для других targets используется соответствующий путь artifacts. Запуск proxy не доказывает VPN Connected и не настраивает системный туннель. Фактическая готовность платформы указана в [platforms](../docs/platforms.md).

## Релизы GitHub

Публичная версия ядра хранится в [RELEASE-VERSION](../RELEASE-VERSION).
Для Stable пометьте коммит из `master` тегом `vX.Y`, где версия
совпадает с файлом. Первый выпуск — `v0.1`. После него каждый
push в `master` собирает Nightly с тегом `nightly-X.Y.N`.
Счётчик N начинается с 1 для новой версии X.Y и считает коммиты основной
линии. SHA исходного коммита записывается в метаданные выпуска. Первый
Nightly для коммита Stable можно запустить вручную через workflow
BlazeCore releases. Повторный запуск сохраняет уже опубликованный выпуск.

Выпуски содержат CLI для Windows x86_64 и Linux x86_64, лицензии и
`SHA256SUMS`. Blazer может закрепить точный тег и SHA-256 архива
`blazecore-x86_64-pc-windows-msvc.tar.gz`.
