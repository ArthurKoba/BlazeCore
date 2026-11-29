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

## XHTTP

`xhttp_interop` использует официальный Xray v26.11.9 как единственный внешний
эталон. Унаследованный workflow проверяет SHA-256 релизного архива. Для
локального запуска укажи путь к `xray` и версию в `BLAZECORE_TEST_XRAY_BIN` и
`BLAZECORE_TEST_XRAY_VERSION`.

```sh
BLAZECORE_TEST_XRAY_BIN=/path/to/xray BLAZECORE_TEST_XRAY_VERSION=26.11.9 \
  cargo test --locked --features optional-peer-tests --test xhttp_interop -- --test-threads=1
```

В WSL с Xray v26.11.9 прошёл весь обычный набор из 41 теста.
В него входит восстановление BlazeCore после остановки чтения за сервером
Xray в HTTP/1.1 и HTTP/2 с лимитами клиента по умолчанию.
Отдельный бенчмарк передаёт по 16 МиБ в каждом направлении и сверяет
содержимое байт в байт. Для прогона с двухсекундной паузой чтения,
RTT 0 и 150 мс и POST размером 32 768 и 1 000 000 байт запусти в Linux
с теми же переменными Xray:

```sh
XHTTP_BENCH_PAUSE_SECS=2 cargo test --locked --features optional-peer-tests \
  --test xhttp_interop packet_up_throughput_and_stall_qualification \
  -- --ignored --nocapture --test-threads=1
```

В WSL с Xray v26.11.9 прошли все 12 сочетаний бенчмарка, включая
Xray ↔ BlazeCore в обеих ролях и контрольный прогон Xray ↔ Xray.

На Linux в WSL матрица с Xray v26.11.9 проверила 33 комбинации режима,
версии HTTP и направления между ядрами. В каждой комбинации проверены
TCP и UDP. Ещё 36 проверок покрывают размещение session ID и sequence
в `packet-up` в обе стороны.

Матрица uplink проверила ещё 150 комбинаций с TCP и UDP в обе стороны.
Она перебирает `packet-up`, `stream-up` и `stream-one` через H1 без TLS,
H1 с TLS, H2, H3 и REALITY. Для `packet-up` она скрещивает `GET`, `OPTIONS`
и `PATCH` с телом, заголовками и cookies. Для потоковых режимов проверены
`PUT`, `PATCH` и `OPTIONS`. В матрицу входят четыре места для padding и обе
его кодировки. Отдельный тест проверяет переоткрытие соединения по XMUX.
Тест cookie с ключом по умолчанию и session ID длиной 512 байт проверяет
TCP и UDP с обеими ролями Xray.

BlazeCore отправляет download GET на отдельный адрес при `download_settings`.
Адрес, HTTP Host, путь, заголовки, версия HTTP, TLS/REALITY, параметры
сокета, размещение session ID и padding задаются независимо для download.
Обе части передают один session ID. При отдельном download `auto` под
REALITY выбирает `stream-up`.
Сетевые тесты проверили раздельную сессию Xray → BlazeCore, H1 без TLS на
upload с H2/TLS на download и TCP на upload с H3/QUIC на download.

Клиент поддерживает `uplinkHTTPMethod`, отправку packet-up в теле, заголовках
или cookies, пользовательские session ID и настройки padding. Сервер различает
GET download и GET packet-up по sequence. Имя cookie для packet-up по умолчанию
`x_data`. Входящие session ID ограничены размером HTTP-полей слушателя.

XMUX управляет параллельными сессиями, бюджетом запросов и сроком повторного
использования соединений H2/H3. Для раздельного подключения профиль download
задаётся самостоятельно. В `h2Params` работают лимиты потоков, кадров и окон, таблицы
HPACK, idle PING и тайм-аут записи.

BlazeCore считает сессии, запросы и время жизни на уровне логического HTTP-клиента
XMUX. Для одного клиента могут работать несколько физических соединений H2/H3.
Явный `pool.max_connections` задаёт общий лимит физических соединений BlazeCore.
В `packet-up` сессия учитывает запросы в порядке отправки и переключает
upload на другой логический клиент при исчерпании лимита запросов или
времени переиспользования. Ротация сохраняет исходный download и не
прибавляет новую активную сессию к счётчику выбранного upload-клиента.
В WSL прошли 56 локальных проверок и семь интеграционных тестов с Xray v26.11.9.
Они включают ротацию `packet-up` и работу двух физических QUIC-соединений под
одним логическим клиентом. После сверки порядка ротации прошли 58 локальных
проверок и три интеграционных теста с Xray, включая клиентскую матрицу VLESS
и тест позднего ACK при открытом download.
Настройки HTTP/3 поддерживают BBR, Reno, `force-brutal`, пределы окон,
потоков и тайм-аутов, а также отключение GSO и поиска MTU. Окна Quinn
фиксированы и ограничены лимитами ресурсов BlazeCore. Обмен TCP и UDP с обоими
алгоритмами проверен с Xray в роли клиента и сервера.

`bbrProfile` выбирает `conservative`, `standard` или `aggressive`.
По умолчанию XHTTP/3 использует `standard`. Профили задают начальное окно
в 32 пакета, пороги роста 2, 3 и 4 RTT, коэффициенты pacing и окна
перегрузки, а также обработку пачек ACK. В WSL каждый из трёх профилей
передал TCP и UDP с Xray v26.11.9 в обеих ролях. Семь интеграционных
проверок XHTTP прошли. Контроллер сохраняет состояние отправки по каждому
пакету и обновляет модель после обработки ACK и потерь. Измерение скорости
использует меньшую из скоростей отправки и доставки. `conservative` также
использует историю точек ACK при оценке пачек. Выход из ProbeRTT учитывает
раунд, который завершился до истечения таймера.
[Оценка доставки в Xray v26.11.9](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/hysteria/congestion/bbr/bandwidth_sampler.go)

В WSL прошли девять тестов BBR и семь интеграционных тестов XHTTP/3.
Отдельный прогон через локальный UDP-ретранслятор проверил все три профиля
со сменой ролей BlazeCore и Xray v26.11.9. В каждом из шести случаев
передано 753 КиБ TCP в каждом направлении. Ретранслятор удалял три
датаграммы в каждом направлении, менял задержку от 4 до 36 мс и подтвердил
перестановку пакетов.

`force-brutal` переключает контроллер после рукопожатия, использует
`brutalUp` как скорость отправки на каждой стороне и учитывает потери
по числу пакетов. `brutalDisableLossCompensation` отключает корректировку
скорости по потерям. С Xray v26.11.9 на Reno проверены TCP и UDP в обеих
ролях и ограничение скорости BlazeCore на передаче более 512 КиБ.
Локальные тесты проверяют расчёт задержки, истечение выборки потерь,
выключение компенсации и проверку `brutalUp`.

Browser Dialer в CLI передаёт запросы `packet-up` браузеру через локальный
WebSocket. Обмен TCP и UDP и повторная сессия проверены реальным Chrome в
headless-режиме с Xray v26.11.9.

Последовательные H1-сессии `packet-up` могут переиспользовать upload-сокет на
том же маршруте в пределах одного логического клиента XMUX. Сокет возвращается
в пул после дочитывания ответа и учитывается в `pool.max_h1_connections`.
Локальный тест измерил три TCP-подключения для двух сессий и проверил
вытеснение простаивающего сокета при смене маршрута. В WSL прошли десять
локальных H1-тестов и три интеграционных теста с Xray v26.11.9.

Серверный флаг `disableStatelessReset` управляет отправкой QUIC Stateless
Reset. В WSL BlazeCore и Xray v26.11.9 одинаково обработали датаграмму
с CID истёкшего соединения, который выдал тот же слушатель. Оба отправили
ответ с выключенным флагом и промолчали со включённым.
Прошли четыре теста Quinn и семь интеграционных тестов XHTTP/3. Один из них
проверил TCP и UDP с включённым флагом на каждом из двух серверов.
После выделения запуска XHTTP/3 в отдельную функцию повторно прошли три
затронутых интеграционных теста и проверка Stateless Reset на слушателе
BlazeCore. Обычный QUIC-слушатель ответил пакетом Server Initial.

Тест с фиксированной последовательностью отправок, ACK и потерь проверяет
числа для STARTUP по формулам Xray v26.11.9. При MTU 1250 байт и минимальном
RTT транспорта 20 мс начальное окно составляет 40 000 байт. Начальный
темп отправки для трёх профилей составляет 36, 46,16 и 48 Мбит/с.
После первого ACK с потерей окно выросло до 42 500 байт, после
запоздалого ACK — до 43 750 байт. В обоих событиях темп составил 16 Мбит/с.
По формулам релиза проверены DRAIN и цикл PROBE_BW для всех трёх профилей.
При BDP 20 000 байт переход в PROBE_BW происходит при 20 000 байт в пути.
При превышении BDP `conservative` сохраняет коэффициент pacing 0,75,
а `standard` и `aggressive` переходят к 1,0 по истечении RTT. В тесте Recovery
проверены окна после входа в Conservation, перехода в Growth и выхода.
Отдельные тесты проверяют округление BDP, пересчёт окна при изменении MTU,
порог потерь полного начального окна в `conservative` без замера при полной
нагрузке и фиксированный запас 1452 байта перед запуском таймера PROBE_RTT.
При снижении оценки скорости с 2 до 1 МБ/с текущая пачка ACK проверяется
по прежнему пику. Это сохраняет окно на 40 000 байт в тесте. Все 17 тестов
BBR прошли в WSL.
[Формулы BBR в Xray v26.11.9](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/transport/internet/hysteria/congestion/bbr/bbr_sender.go)

`quicParams.debug` включает диагностику BBR и Brutal на выбранном клиенте
или слушателе. Записи идут через фильтр логов BlazeCore. Для событий
запуска, фазы и MTU и для статистики ACK и потерь Brutal используйте
`RUST_LOG=blazecore::xhttp::quic_congestion=info`. Уровень `trace` также
показывает окно перегрузки, pacing и оценки BBR по каждому событию
обратной связи. В Xray v26.11.9 этот флаг включает вывод на весь процесс.
В WSL оба контроллера проверены с Xray в обеих ролях и при обоих значениях
флага. Все восемь подключений передали данные. При `true` логи BlazeCore
содержали запуск и обратную связь контроллера, при `false` таких записей
не было даже при уровне `trace`.
[Настройка диагностики в Xray](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_finalmask.go#L1214-L1217)
[Настройки XHTTP](src/content/docs/protocols/xhttp.md) ·
[Раздельное подключение в Xray](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/splithttp/dialer.go#L312-L425) ·
[Настройка Stateless Reset в Xray](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/splithttp/hub.go#L448-L470)

Клиент XHTTP/3 включает профиль ChromeParrot по умолчанию.
`quic_params.disableChromeParrot: true` выбирает нативный QUIC.
Захват в WSL подтвердил совпадение с Xray v26.11.9 по размеру
первого UDP payload (1250 байт), длине DCID (8 байт), пустому SCID и
однобайтовому номеру пакета. С настройками ресурсов по умолчанию BlazeCore
объявляет меньшие окна. При `quic_receive_window: 15728640` и
`quic_stream_window: 6291456` захват подтвердил тот же набор из 13
параметров и те же фиксированные значения, включая DATAGRAM (65536).
Случайные поля соответствуют формату GREASE и RFC 9368.
В QUIC ClientHello при стандартном наборе групп совпали шифры, расширения,
ALPN/ALPS, алгоритмы подписи, порядок и размеры долей X25519MLKEM768 и X25519.
В захватах Xray и BlazeCore с включённым профилем ClientHello занял две
UDP-датаграммы по 1250 байт. Номера пакетов 1 и 2 занимали 1 и 2 байта.
Первая датаграмма несла начало и конец ClientHello, вторая — оставшиеся
байты. В обеих датаграммах CRYPTO-кадры перемешаны с PING и PADDING.
Результат совпал и с ограниченными окнами BlazeCore.
Клиент отправляет ACK сервера и свой Finished на уровне Handshake в
отдельных датаграммах. Локальный тест Quinn расшифровал обе датаграммы
и проверил состав кадров. Также проверен QUIC Retry с профилем ChromeParrot.
После смены значения по умолчанию прошли восемь интеграционных тестов с
Xray v26.11.9, включая матрицу трёх режимов и раздельный download.
Захват подтвердил тот же формат Initial для отсутствующего блока
`quic_params`, пустого блока и явного `disableChromeParrot: false`.
При `disableChromeParrot: true` захват показал нативный Initial.
При лимите в один прикладной поток профиль оставляет три служебных
однонаправленных потока для HTTP/3 и QPACK. В WSL проверены два
одновременных подключения `stream-one` между экземплярами BlazeCore,
повторная сессия и UDP в том же сценарии.
[Профиль ChromeParrot в зависимости Xray](https://github.com/apernet/quic-go/blob/184d081eef3e/chrome_parrot.go)

Для повтора укажите путь к бинарнику в `BLAZECORE_TEST_XRAY_BIN` и установите
`BLAZECORE_TEST_XRAY_VERSION=26.11.9`.

```text
cargo test --locked --features optional-peer-tests,ffi --test xhttp_interop -- --test-threads=1 all_modes_and_versions split_download xray_xhttp_
```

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
