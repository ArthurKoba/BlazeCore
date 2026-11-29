# Поэтапный переход BlazeCore к Clean Architecture

Этот контракт задаёт целевые владельцы и критерии переноса всего ядра.
[Архитектура](architecture.md) описывает фактические границы, исходники —
реализацию. Приоритеты, назначения и свидетельства исполнения принадлежат
рабочему трекеру/чату, а не этой карте. Первый перенос URL-test policy не
означает, что остальные модули уже разделены.

## Направление зависимостей

Цель — модульный монолит с compiler-enforced внутренними границами:

```text
CLI / controller / JNI / C ABI ──→ application ──→ domain
                                      │               ↑
                                      └──→ matching ──┘
protocol / platform / storage adapters ──→ application
composition root ──→ application + конкретные adapters
```

Domain владеет правилами и значениями без I/O, глобальных часов, runtime,
конфигурационных DTO и wire serialization. Application координирует сценарии
через необходимые ему порты. Порт вводится для реального взаимодействия с
внешним эффектом; чистая функция не требует искусственного интерфейса.
Infrastructure исполняет сетевые, криптографические, платформенные и storage
операции. Composition root выбирает реализации и владеет runtime scope.

Текущие границы заданы в манифестах workspace. У
[blazecore-domain](../src/domain/Cargo.toml) нет зависимостей.
[Blazecore-application](../src/application/Cargo.toml) использует локальные
domain и matching. [Blazecore-matching](../src/matching/Cargo.toml) использует
domain и закреплённые алгоритмические зависимости для поиска имён, IP-сетей
и регулярных выражений. Основной crate содержит composition и адаптеры.
[Правила проверки зависимостей](development.md#локальный-цикл) задают
допустимые направления и возможности каждого внутреннего crate.

## Термины и контракты

Flow — логический поток байтов или датаграмм с original/effective destination.
Carrier переносит поток или пакеты; TCP carrier может переносить UDP.
Security/handshake (TLS, Reality) отделяется от proxy framing/auth (VLESS,
Trojan, SOCKS и другие) и packet tunnel (WG/AWG). Hysteria2, TUIC и XHTTP
имеют собственные ограничения композиции: общий интерфейс не даёт права
произвольно переставлять их. Capability описывает роль, data plane, допустимую
позицию и ограничения; конкретные wire settings проверяет сам адаптер.

Byte stream, datagrams и IP packets — разные data plane: stream не сохраняет границы сообщений, datagram сохраняет их, IP packet несёт сетевой заголовок. QUIC connection может содержать несколько логических streams и datagrams; это не один Flow. ClientHello fingerprint задаёт наблюдаемый профиль handshake, certificate pin проверяет identity сертификата/ключа; эти настройки не взаимозаменяемы.

RegisteredDevice/enrollment отличается от TunnelPeer/ключа, TransportConnection и logical stream, protocol UDP association, TLS resumption state и SessionLease. Скопированный static credential не доказывает одно физическое устройство. Будущий admission устройства/lease должен исполняться сервером; локальные resource/probe admission ограничивают ресурсы и не предоставляют право доступа. Владение и threat model описаны в [Device и Session](architecture.md#device-и-session); новые модели и протокол сейчас не вводятся.

Route policy возвращает решение/ключ пути, а application удерживает выбранный
путь для жизни соединения. Смена selector не перенаправляет активные TCP/UDP.
DNS Unknown и запрет resolution различаются; fake-DNS restoration и passive
sniffing не должны терять исходное назначение или уже прочитанный prefix.

Core URL-test — существующий автоматический выбор upstream по HTTP-пробе.
Он не является клиентским leastPing, наблюдением сети Blazer, protocol keepalive
или доказательством VPN Connected. Новая клиентская policy не переносится в core
под видом очистки архитектуры.

## Первичные основания протокольных границ

Эти источники обосновывают термины и ограничения модели; они не подтверждают
платформенную готовность BlazeCore и не заменяют interop tests.

- [WireGuard conceptual overview](https://www.wireguard.com/) описывает
  cryptokey routing и roaming endpoint: public-key peer не равен физическому устройству.
- [AWG NewPeer/peer implementation](https://github.com/amnezia-vpn/amneziawg-go/blob/master/device/peer.go)
  и [настройки AWG](https://github.com/amnezia-vpn/amneziawg-go/blob/master/README.md)
  сохраняют key-based peer model; obfuscation settings не являются enrollment.
- [VLESS codec Xray v26.11.9](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/proxy/vless/encoding/encoding.go)
  и [VMess specification](https://www.v2fly.org/en_US/developer/protocols/vmess.html)
  задают protocol authentication; possession UUID/derived key не доказывает отдельное устройство или SessionLease.
- [Hysteria2 protocol](https://v2.hysteria.network/docs/developers/Protocol/)
  связывает HTTP/3 authentication, QUIC streams и datagrams;
  [XHTTP dialer Xray v26.11.9](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/transport/internet/splithttp/dialer.go)
  показывает зависимость carrier/mode от HTTP версии. Это constraints композиции.
- [QUIC RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000), особенно
  разделы 2 и 9, различает streams, connection и migration;
  [TCP RFC 9293 §2.2](https://datatracker.ietf.org/doc/html/rfc9293#section-2.2)
  и [UDP RFC 768](https://datatracker.ietf.org/doc/html/rfc768) задают разные
  гарантии byte stream и datagram.

## Вертикальные границы переноса

Каждая строка — отдельный проверяемый перенос поведения, а не массовый move.
Порядок зависимостей: health policy → probe orchestration; значения и capabilities
→ graph/routing; routing + resources → общий lifecycle и composition.
Протоколы и платформы переносятся адаптерами после фиксации соответствующих портов.

| Область и текущий владелец | Целевое разделение | Условие приёмки |
| --- | --- | --- |
| Автоматический выбор: `control/url_test.rs` | Domain freshness/tolerance/incumbent/revisions/lazy scheduling; control переводит config, время и health presentation | Domain используется runtime; exact TTL/tolerance, TCP/UDP, fallback, revision fencing и lazy/recheck tests |
| Probes: `control/probes.rs` | Application orchestration через ProbeExecutor, route acquisition, cancellation/clock; HTTP HEAD/TLS executor и API history serialization — adapters | Сохранены admission fairness, bounded concurrency, полный budget после admission, local/remote failure, generation/epoch fences |
| Selectors: `control/selection.rs`, store/catalog | Domain membership/default rules; application durable-write-before-publish; filesystem/JSON adapter | No-op не инвалидирует samples; storage failure не публикует выбор; prepare/activate reconciliation сохраняется |
| Значения адресов: `address.rs` | Domain endpoint/port ranges; config codec и DNS resolution — adapters/port | IPv4/IPv6/domain/Unix адреса и диагностические ошибки сохранены; value operations без native DNS |
| Граф: `config/compiler.rs`, `resolved.rs`, `composition.rs`, `client_proxy_chain/composition.rs` | Domain typed nodes/capabilities/compatibility/selection; application immutable validated plan; composition root связывает connector/certificate handles | Unknown refs/cycles/expansion limits, role/position constraints, alternative vs sequential branches; source/resolved type separation и compile-fail tests |
| Routing: `rules`, `rule_set`, `client_proxy_selector.rs`, `routing` | Domain routing outcomes, route keys и политика подготовки; matching predicates/compile budgets; application подготовка цели, DNS/sniff effects и first-match; concrete chain execution adapter | First-match, Unknown/may_resolve, TCP/UDP eligibility, destination semantics и allocation/property tests |
| Resources и flow/session: `resources`, packet managers, flow registry | Domain arithmetic/limits; application runtime-scoped admission and cancellation; mutex/notify/telemetry adapters | RAII permits, queue/payload/connection/task bounds, отказ до роста памяти; независимые runtime instances |
| Ingress: `tcp/ingress.rs`, `tcp_handler.rs`, UDP ingress | Application stream/datagram requests и route/connect; protocol adapters auth/address/framing; carrier pooling отдельно | TCP half-close, datagram bindings, prefix retention, cancellation; protocol handler не создаёт concrete router |
| Protocol/security/transport: `vless`, `vmess`, `shadowsocks`, `trojan_handler.rs`, SOCKS/HTTP/Snell/AnyTLS, `hysteria2_server.rs`, `tuic_server.rs`, `xhttp`, QUIC/H2/WebSocket/TLS/Reality | Infrastructure adapters за capability/ingress/connector ports; registries создаёт composition root | Векторы, framing/handshake/interop, lazy dialing, pooling route identity, bounded buffers и transport-specific constraints; crypto не переписывается ради слоя |
| Packet plane: `wireguard`, `ip_stack`, `tun` | WG/AWG backend и smoltcp остаются infrastructure; общие routing/application ports; PacketIo отделён от OS device | Backend различия, checksums/MTU/allowed IPs, TCP/UDP, packet backpressure и cleanup проверяются отдельно по платформам |
| Platform: `desktop`, `tun/device`, `socket_policy.rs`, FFI platform glue | OS adapters владеют fd/Wintun/routes/DNS/socket-protect; application видит session/capability ports | Permission errors, mobile fd ownership, service peer verification, rollback/removal; Windows evidence не переносится на Android/iOS |
| Lifecycle/composition: `process/supervisor.rs`, `cli`, `ffi/common.rs`, config runtime factories | Общие application prepare/start/reload/stop; отдельные delivery adapters; один composition root на platform profile | Listener reservation, transactional activation/rollback, serialized start/stop, opaque handles и panic containment; check не активирует сеть |
| Observability: `logging`, control history/counters | Ограниченные typed core observations; application facade; local/export adapters | Backpressure/sampling/cardinality/redaction, no mandatory network export; overhead измеряется, не объявляется нулевым |

Device enrollment, server admission/revocation, strategy search, DPI и dynamic
modules остаются продуктовыми/исследовательскими целями
[vision](vision.md), а не новыми сущностями текущего рефакторинга. Их контракты
появляются вместе с соответствующим подтверждённым сценарием.

## Фактически выделенные границы

URL-test rules исполняет [SelectionState](../src/domain/lib.rs). Он получает
монотонное время явно и возвращает typed Health/выбор/check-due. Внутри нет
mutex, Tokio, socket/HTTP, parser DTO или чтения часов.
[Control adapter](../src/control/url_test.rs) сохраняет прежние публичные методы,
валидирует и нормализует конфигурацию, владеет mutex/task-local background и
переводит Tokio Instant в std Instant. Список участников заимствуется при выборе:
новой копии графа или фонового потока нет.

Сохраняются freshness `age <= 2 * interval + timeout`, inclusive tolerance,
порядок участников при равных delays, отдельные TCP/UDP incumbents,
fallback при отсутствующих/неуспешных/stale пробах, revision fencing и прежние
lazy/recheck/cancel transitions. API строки health создаёт внешний adapter.

[Probe-attempt use case](../src/application/probe.rs) управляет preflight,
full-budget bookkeeping, захватом revision tickets и решением о публикации.
Local failures и queued expiry не меняют health/history; полный timeout — remote
failure. Explicit status filter меняет URL history, но не automatic samples.
[StatusPolicy/Observation](../src/domain/probe.rs) используются и сценарием, и
реальным HTTP executor, без повторного status matching.

Порты execution, deadline/cancellation boundary и generation-safe recorder
реализованы [root adapters](../src/control/probes/). HTTP HEAD, Host/path, TLS,
guarded DNS и concrete route acquisition остаются там. Future холодный, I/O
начинается при poll; priority shutdown → epoch → timeout и inline drop до
освобождения admission сохраняются. Recorder проверяет generation/epoch и
публикует history/automatic samples под прежним atomic guard; предварительная
проверка не заменяет эту границу. Root сохраняет API JSON, concurrency16,
Tokio permits, задачи и deadline driver.
[Application scheduler](../src/application/probe_scheduler.rs) исполняет
периодические и запросные раунды, задаёт справедливый порядок попыток по URL,
начинает полный бюджет после admission и ограничивает историю попыток.
Метки времени подаёт адаптер. При отмене и смене поколения прежний раунд не
публикует результат через recorder.

[Manual selection domain](../src/domain/manual_selection.rs) владеет membership,
defaults и effective choices; [application selection](../src/application/selection.rs)
вызывает persistence port до изменения explicit state. Root store сериализует и
пишет файл, control публикует snapshot. No-op сохраняет его identity и automatic
samples; persistence failure не публикует выбор. Подготовка и reconciliation
проверяют capacity без записи.

[Resource domain](../src/domain/resources.rs) исполняет admission arithmetic и
packet policy. [Root Budget](../src/resources.rs) сохраняет mutex, RAII permits,
Notify и runtime ownership, а [packet adapter](../src/resources/packet.rs) переводит
конфигурацию с прежними defaults. Limit и snapshot читаются под тем же guard.
[ResourceScope](../src/resources/scope.rs) создаётся при запуске экземпляра
и передаётся потребителям через composition. Reload обновляет лимиты scope
с сохранением выданных разрешений. Владение платформенными ресурсами остаётся
в области lifecycle и platform adapters.

[Routing domain](../src/domain/routing.rs) определяет typed outcomes и правила
перехода Unknown/may-resolve; [application routing](../src/application/routing.rs)
сохраняет first-match и повторную проверку того же правила после разрешения.
[Подготовка и выбор маршрута](../src/application/route_preparation.rs)
используются в selector для TCP и UDP. [Domain](../src/domain/route_preparation.rs)
задаёт происхождение цели, условия sniffing и кэша, ключи правил и политику
переопределения назначения. Selector передаёт предикатам признаки соединения,
делегирует DNS lookup и связывает индекс правила с группой соединений.
[Matching](../src/matching/lib.rs) владеет нормализацией имён, IP-сопоставлением,
предикатами и бюджетами компиляции. Форматы конфигурации и эффекты чтения
источников принадлежат внешним адаптерам.

[Runtime graph domain](../src/domain/graph.rs) владеет immutable topology,
capabilities и нейтральной проверкой layout/ограничений.
[Application graph](../src/application/graph.rs) выбирает полный путь через
порты choice effects и leaf sink. Composition root связывает leaf keys с
конкретными connector handles, хранит counters/selector view и переводит
ошибки. [Application compile plan](../src/application/compile_plan.rs)
раскрывает ссылки и преобразует планы в связанные цепочки через порт
компиляции листьев. Планы и бюджеты расширения задаёт [domain source plan](../src/domain/source_plan.rs).
[Адаптер компиляции](../src/config/compiler.rs) преобразует source DTO,
проверяет протокольные ограничения и связывает конкретные настройки.
[Group plan](../src/domain/group_selection.rs) хранит упорядоченные outer
alternatives, UDP eligibility и direct-path facts; [application group selection](../src/application/group_selection.rs)
исполняет preflight, выбор cursor/path и automatic DNS touch. Root сохраняет
atomic wrapping tickets и concrete chain handles. TCP cursor независим,
UDP и direct DNS используют общий cursor. Форматы конфигурации и сборка
конкретных connector handles остаются во внешнем crate.

[Endpoint domain](../src/domain/endpoint.rs) владеет адресами, endpoint,
диапазонами портов, масками и состоянием разрешённого назначения. Root
[wrappers](../src/address.rs) хранят canonical value один раз и предоставляют
заимствованный доступ либо перемещение владения. Текстовые CONFIG/HTTP authority
грамматики и string serde остаются в [codec adapter](../src/address/codec.rs),
а native bind lookup — в [native adapter](../src/address/native.rs).
Проверка native DNS policy предшествует hostname lookup; scoped IPv6 literals
обходят DNS. Неиспользовавшиеся serde derives приватных Address/AddressMask
удалены; реальные string formats конфигурации сохранены. Domain не разрешает
hostname и не зависит от конфигурационных DTO, serde или native I/O.

[Ingress domain](../src/domain/ingress.rs) задаёт reply checkpoint и disposition.
[Application ingress](../src/application/ingress.rs) исполняет
prepare → optional optimistic ACK → inspect → route → fresh acquisition →
final ACK/initial data и обработку ошибок. Сценарий используют Raw TCP,
HTTP/2 CONNECT, AnyTLS, [H2Mux и Naive TCP](../src/tcp/ingress/implicit.rs),
[native TCP Hysteria2 и TUIC](../src/tcp/ingress/native_quic.rs)
и [packet TCP](../src/routing/packet_tcp.rs). Адаптеры владеют часами, отменой,
wire replies и sniff/route/connector I/O. Raw route budget начинается до prepare,
HTTP/2 CONNECT и AnyTLS — после early ACK. H2Mux записывает статус успеха при
первой записи, а Naive проверяет назначение до HTTP 200 и читает поток после
снятия padding. Packet TCP начинает route budget после подготовки цели и
использует отдельный setup budget на подключение и initial data.
Selector/resolver setup services освобождаются до relay, выбранный маршрут
сохраняется потоком. Datagram/UoT и другие прямые protocol consumers
используют [application datagram setup](../src/application/datagram_setup.rs)
в мигрированных fixed и addressed путях. Fixed сохраняет свой peer и порядок
ACK/peek, addressed сохраняет исходный wire-адрес для ответов и использует
переданный resolver без резервного DNS. [Association policy](../src/application/datagram_association.rs)
и [domain lifecycle](../src/domain/datagram_association.rs) задают admission до
удержания пакетов, допуск в block cache и завершение с отдельными таймаутами
router и packet manager. UdpRouter и PacketUdpManager сохраняют таблицы,
очереди и I/O в адаптерах. [QUIC-композиция](../src/quic_server.rs) связывает
маршрутизацию и бюджет экземпляра с открытием UDP-ассоциаций. Hysteria2 и TUIC
получают готовую операцию открытия, а их адаптеры сохраняют идентификаторы,
фрагментацию, режимы ответов и отмену. Успех setup сам по себе не подтверждает
VPN Connected.

[XHTTP connector](../src/xhttp/connector.rs) использует общую подготовку
carrier/settings для проверки и запуска. Offline preflight проверяет
совместимость и ёмкость до сборки runtime транспорта. Настройки безопасности,
inner handler, transport binding и wire I/O остаются в адаптере.

[Runtime domain](../src/domain/runtime.rs) задаёт режимы и стадии lifecycle.
[Application runtime](../src/application/runtime.rs) исполняет порядок запуска
workers, публикации/активации, резервирования, retirement и восстановления
конфигурации через opaque resource handles. Процесс и мобильный FFI потребляют
эти сценарии. INITIAL публикует controller/API до workers; reload запускает
кандидата до публикации; при ошибке application пытается восстановить
предыдущую конфигурацию. Неудача восстановления приводит к полной очистке
с сохранением обеих ошибок.
Каждая фаза reload имеет отдельную cancellation boundary; Tokio select и
сигналы остаются в process adapter. Повторные bind-попытки ограничены прежним
бюджетом и каждый раз вызывают application recipe.

Остановка процесса отключает network capture до workers и закрывает каждый
certificate registry непосредственно перед его DNS checkpoint. Mobile сохраняет
отдельные startup-failure и final-stop recipes; финальная ошибка checkpoint
имеет приоритет над результатом TUN, startup cleanup сохраняет исходную ошибку.
[Application runtime preparation](../src/application/runtime_preparation.rs)
задаёт порядок подготовки ресурсов для запуска и reload CLI и первичного
запуска мобильного FFI. Режим Check готовит локальные источники и пути
сертификатов. Режим Runtime дополнительно управляет получением cache lease и
bootstrap rule sources. Процесс готовит DNS кандидата в существующем scope.
FFI создаёт scope сеанса и удерживает reporter на время подготовки DNS.
[Desktop initial](../src/application/desktop_initial.rs) координирует
загрузку конфигурации, подготовку network session и кандидата, подключение
packet adapter, резервирование listeners и активацию reload watches.
Чтение и разбор конфигурации, DNS, сертификаты, NTP, WireGuard, listeners,
fd ownership, mutex/handles, watches и Tokio cancellation остаются во
внешнем crate.
Running означает живой runtime. VPN Connected требует приёмки data path.

[WorkerCount](../src/thread_util.rs) передаётся от запуска к фабрикам и задаёт
размер рабочих наборов. [RuntimeClock](../src/clock/runtime.rs) передаётся тем же
runtime и публикует его NTP-коррекцию с привязкой к сроку жизни публикации.
TLS/QUIC и [VMess replay cache](../src/vmess/replay.rs) используют часы своего
runtime. Серверная фабрика удерживает replay cache при перезагрузке конфигурации.

[EgressSockets](../src/socket_util/egress.rs) связывает исходящие сокеты с
транспортной фабрикой запуска. FFI передаёт одну отзываемую защиту сервису и его
адаптерам. [Desktop NetworkSession](../src/desktop/mod.rs) передаёт фабрике
политику egress своего сеанса. Платформенные владельцы Linux и Windows
управляют исходящими интерфейсами, маршрутами и bootstrap DNS в пределах
сеанса. Порядок активации и остановки задаёт application runtime.
При reload оба адаптера разбирают свои параметры и применяют [правило сохранения
топологии](../src/domain/runtime.rs). Включение, отключение и изменение
управляемой топологии требуют перезапуска.

[Connection observations](../src/application/connection_observations.rs)
ограничивает заметки setup и вычисляет traffic rate и переходы между успешным
RSS и сериями ошибок. Clash API снимает системные показания, держит интервал и
выдаёт прежние JSON-поля.

## Приёмка каждого следующего переноса

1. Зафиксировать observable контракт, владельца эффектов, resource lifetime и
   минимальный вертикальный consumer. Не переносить каталог без использования
   нового владельца действующим runtime.
2. Снять обратные зависимости, адаптировать config/wire/ABI на внешней границе.
   Добавить новую границу в автоматический gate до объявления переноса завершённым.
3. Проверить изменённые правила и существующих consumers. Новые/изменённые
   функции проходят cognitive complexity <=15; лицензии, protected patches и
   source/resolved guarantees сохраняются.
4. После стабилизации выполнить полный локальный gate один раз; platform/ABI,
   privileged, network interop и resource/performance evidence получать отдельно
   там, где меняется соответствующая гарантия. Отсутствующий стенд остаётся
   ограничением приёмки.

[Архитектурный gate](../downstream/scripts/architecture.ps1) входит в verify:
Cargo metadata проверяет допустимые обычные безусловные зависимости domain,
application и matching по [правилам разработки](development.md#локальный-цикл).
Проверка дерева исходников ограничивает драйверы, включение внешнего кода,
типы runtime и протоколов, а также неявные обращения к часам. `tests.rs` может
задавать время и использовать std test synchronization и task/pin primitives
для fake ports.
[Fixtures](../downstream/scripts/test-architecture.ps1) проверяют отклонение
нарушений. Compiler проверяет фактическую crate dependency direction.
Синтаксический guard — дополнительная защита от случайной эрозии, не security
sandbox против намеренного обхода правил.

Целевые проверки Windows и WSL покрывают scoped desktop policy и перенос
packet TCP. Native TCP Hysteria2 и TUIC прошли целевые проверки ingress.
H2Mux, Naive TCP, новые сценарии подготовки и правило проверки топологии
подключены в исходниках. Приёмку мобильного lifecycle на устройстве
и системной VPN-интеграции учитывает [статус платформ](platforms.md).
Финальный общий gate проверяется отдельно.

Завершение всей миграции требует применения этих критериев ко всем строкам
карты, общего application API у CLI/controller/FFI, композиции через порты и
платформенных свидетельств. Только тогда допустимо утверждать, что ядро целиком
перешло на Clean Architecture.
