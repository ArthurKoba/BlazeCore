# Совместимость с Xray

Эталон сравнения — [Xray v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)
(`676eaf6`), с [uTLS `a13c59ffe98b`](https://github.com/refraction-networking/utls/tree/a13c59ffe98b).
BlazeCore реализует поведение на Rust. Официальный бинарник Xray запускается
локально как тестовый собеседник.

## Отпечатки TLS

Фикстура [реестра имён](../tests/fixtures/xray/v26.11.9-fingerprints.json)
охватывает все 64 имени из [трёх таблиц Xray](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/tls.go)
и пустое значение, выбирающее профиль Chrome по умолчанию. В списке есть
Chrome, Firefox, Safari, iOS, Android, Edge, 360, QQ, версии, режимы PSK
и варианты случайного выбора.

Тест `xray_fingerprint_parity` загружает публичные конфигурации, делает
SOCKS CONNECT к VLESS поверх TCP + TLS и читает ClientHello на loopback.
Сравнение проверяет шифры, расширения, группы, схемы подписи, версии TLS,
размеры key share и ALPN. Тест нормализует случайные значения GREASE,
проверяет переменный порядок расширений повторным захватом эталона
и для `random` проверяет попадание в набор современных профилей Xray.

`implemented_profiles_exchange_vless_data_in_both_directions` проверяет
передачу полезной нагрузки через VLESS поверх TCP + TLS со сменой ролей
клиента и сервера. `versioned_reality_fingerprints_exchange_data_with_xray`
проверяет загрузку и отправку данных через REALITY с Chrome 155,
Safari 26.3 и Firefox 120.

Укажите путь к проверенному бинарнику из релиза в
`BLAZECORE_TEST_XRAY_REFERENCE_BIN`. Матрица сверяет версию и ревизию.
Для теста REALITY передайте тот же путь в `XRAY_BINARY`.

```text
cargo test --locked --features optional-peer-tests,ffi --test xray_fingerprint_parity --test reality_interop -- --include-ignored --test-threads=1 all_tcp_tls_client_hellos_match_xray implemented_profiles_exchange_vless_data_in_both_directions chrome_psk_profiles_require_and_resume_a_tls_ticket chrome_psk_profiles_resume_vless_through_xray versioned_reality_fingerprints_exchange_data_with_xray
```

### Результаты

В Linux под WSL прошли все 65 сценариев. Матрица охватывает 55 статических
сценариев с учётом пустого значения, селектор `random`, пять генерируемых
профилей `randomized*` и четыре профиля Chrome PSK. VLESS передал данные
через TCP + TLS в 122 комбинациях, по два направления для каждого из 61
сценария с успешным холодным подключением.

Для `randomized*` сравниваются форматы, правила ALPN и время жизни
сгенерированного отпечатка. У `randomized` и `randomizednoalpn` отпечаток
сохраняется в пределах процесса. Варианты `hellorandomized*` генерируют
его на каждом соединении.
[Генератор uTLS](https://github.com/refraction-networking/utls/blob/a13c59ffe98b/u_parrots.go#L3321-L3516)

Все четыре профиля PSK возвращают `tls: empty psk detected` при холодном
подключении и у BlazeCore, и у Xray. Отдельный стенд предварительно
получает TLS 1.3 ticket в общем кэше и проверяет возобновление сессии
после `HelloRetryRequest`. Все четыре профиля также возобновили TLS 1.3
и передали данные VLESS с сервером Xray при `enableSessionResumption`.
Выбор PSK-профиля в конфигурации прокси сам по себе не получает билет.

`hellochrome_115_pq` и `hellochrome_120_pq` используют раскладку
`X25519Kyber768Draft00` из uTLS этой версии Xray. uTLS генерирует
X25519 и ML-KEM-768, затем использует порядок чернового формата
и дополнительный шаг вывода секрета. Для обоих профилей отдельно
подтверждены совпадение ClientHello и обмен VLESS в обе стороны на
Windows и Linux в WSL. На обеих платформах Xray и BlazeCore также
завершили TLS-рукопожатие с тестовым сервером, который выбирал только
черновую группу.
[Реализация uTLS](https://github.com/refraction-networking/utls/blob/a13c59ffe98b/key_schedule.go#L232-L315)

Профиль 360 7.5 и его псевдонимы `360` и `hello360_auto` прошли сравнение
ClientHello и обмен VLESS в обе стороны с ECDHE + AES-CBC в TLS 1.2.
Для приёма этих подключений BlazeCore inbound использует явную настройку
`allow_legacy_tls12_cbc: true`. Из объявленных в отпечатке старых наборов
реализовано согласование только для ECDHE + AES-CBC.

В тесте REALITY прошли пять комбинаций и подтвердились два ожидаемых
отказа Xray-сервера с Firefox 120, включая Xray → Xray.

## Поверхность Xray v26.11.9

Области сверки основаны на [публичной конфигурации Xray](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go)
и [реестре транспортов](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go).
Наличие пункта в таблице означает, что он входит в сравнение.

[Реестр полей](../tests/fixtures/xray/v26.11.9-config-surface.json)
фиксирует 117 полей с явными JSON-именами в восьми структурах, включая TLS, REALITY,
транспорт, параметры сокета, Mux, inbound и outbound. Вложенные протокольные
структуры и значения полей проверяются отдельными наборами.

| Область | Что сверять |
| --- | --- |
| Inbound | tunnel/dokodemo-door, HTTP, Shadowsocks, mixed/SOCKS, VLESS, VMess, Trojan, WireGuard, Hysteria, MASQUE, TUN |
| Outbound | block/blackhole, loopback, direct/freedom, HTTP, Shadowsocks, SOCKS, VLESS, VMess, Trojan, Hysteria, MASQUE, DNS, WireGuard |
| Транспорт | RAW/TCP, XHTTP/SplitHTTP, mKCP, gRPC, WebSocket, HTTPUpgrade, Hysteria, MASQUE, XDRIVE |
| Защита | none, TLS, REALITY, версии и ALPN, сертификаты и ключи, отпечатки, возобновление, ECH, настройки сокетов и FinalMask |
| Маршрутизация и DNS | Правила, цепочки, балансировка, geodata, FakeDNS, результаты DNS, политика, reverse, observatory и burst observatory |
| Управление | API и метрики, статистика, управление конфигурацией и серверными сессиями, запуск, reload и остановка |

Для каждого публичного параметра сравнивается результат с пропущенным полем,
явным значением по умолчанию, каждым поддерживаемым значением, допустимыми
границами и недопустимым вводом. Для сочетаний добавляются случаи, в которых
один параметр меняет действие другого, например профиль и ALPN, Vision и
REALITY, XHTTP mode и HTTP version, mux и UDP. Для сетевых функций
доказательство включает трафик в обе стороны с BlazeCore и Xray в каждой
из совместимых ролей. Отдельно проверяется предсказуемый отказ после
неподдерживаемого сочетания, как у удалённых транспортов HTTP и QUIC.

Существующие `xhttp_interop`, `reality_interop`,
`vless_encryption_interop` и `optional_peer` дают тесты по отдельным
сценариям. Новые варианты можно добавлять в соответствующий стенд с явной
версией эталона, ожидаемым эффектом и фактическим результатом на Windows
или Linux.
