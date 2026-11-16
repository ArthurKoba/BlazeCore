# Этапы развития продукта

Это запрошенная продуктовая roadmap без сроков и фиктивных статусов. Исполнение, владельцы задач и evidence конкретных ревизий хранятся в трекере/рабочем чате. Наличие документа не закрывает критерий этапа.

| Этап | Результат и зависимости | Критерий выхода |
| --- | --- | --- |
| M0 — основа | Самостоятельный репозиторий BlazeCore, атрибуция Shoes, правила AI Workflow, закреплённый Rust, pre-push, CI и документация | Локальные проверки и реальный hook. Для каждой платформы отдельно указаны сборочная и эксплуатационная готовность |
| M1 — измерения и profiles | Воспроизводимый baseline памяти/CPU/энергии/latency; desktop/mobile/router resource profiles; measurement и OTel budget | Одинаковая тестовая нагрузка, сохранённый метод и исходные измерения; приняты численные budgets, idle/peak/connection allocations и energy/GB |
| M2 — первый функциональный срез AWG/WG | Актуальный AWG и WireGuard client/server; минимально необходимый versioned adapter/config/start/stop; ранние Cargo flags и memory limits | Выбранный AWG source/version/license, оба направления interop; lifecycle contract tests, Running отдельно от Connected, secrets redaction и cleanup; без ожидания большой реорганизации ядра |
| M3 — граф и развитие интеграции | Selective protocol modules, chains/routes/balancers и развитие client application port | Typed graph/capabilities и bounded resources; воспроизводимые protocol regressions, версия контракта и платформенные ограничения |
| M4 — устройства и сессии | Enrollment, server-side admission/leases/accounting/revocation | Принятая threat model; копирование конфигурации не обходит выбранные server limits; offline/reconnect/revoke сценарии и честные пределы clone protection |
| M5 — DPI и ускорение | Platform adapters, bounded strategy search, good/bad history, warmstart; затем условный prewarm | Ограничены attempts/time/bytes/energy/storage, TTL и отмена; измерен выигрыш first useful byte без неприемлемого idle drain |
| M6 — наблюдаемость и обмен стратегиями | Реализация уже спроектированных OTel boundaries, consent/redaction и возможный strategy aggregation service | Измеренная instrumentation overhead, bounded export, отсутствие секретов, категории данных/удаление и отдельная store/privacy приёмка внешней передачи |
| M7 — платформенная доставка | Router/OpenWrt profiles, Android/iOS lifecycle, signing/package/runtime; external module delivery только после ABI/policy решения | На каждой архитектуре реальные ABI/build/runtime/network evidence; mobile VPN permissions/lifecycle, восстановление и энерготесты; native modules только разрешённым способом |

M1 и аппаратные ограничения влияют на все следующие решения. Instrumentation contract определяется с M1 и не откладывается до M6; M6 — интеграция и экспорт. AWG не должен ждать динамической plugin-системы. Мобильные/роутерные ограничения исследуются заранее, а M7 обозначает полноценную доставку и приёмку.

Перед функциональной реализацией очередного этапа уточняются его границы, зависимости, угрозы, платформы и измеримые критерии. Это не разрешение одновременно реализовывать все перечисленные идеи в bootstrap.
