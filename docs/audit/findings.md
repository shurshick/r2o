# Реестр находок аудита R2O

[Сверка 15 декабря 2026 года](evidence.md#ev-docs-1215) выполнена по [`a98a26a`](https://github.com/t0fox/r2o/tree/a98a26adf56ab7e9e79f0132a79889f356f2fc93). Изменения после `ff82754` до этой точки касаются документов и выпущенных заметок. Ссылки на строки закреплены за проверенным кодом. В протоколах с датой сохранены исходные номера строк и ревизии.

Исходная проверка классификации проходила на `f4d8181`/`fbfb7bd` и `3a23e8d`. [Отчёт 10 декабря](classification-plan-selection-2026-12-10.md) показывает состояние до последующих исправлений. В таблицах ниже статус относится к конкретной находке. Наличие реализации и проверка на реальной сети учитываются отдельно.

Адреса узлов в полевых примерах заменены согласованными обозначениями. [Как читать обезличенные записи](evidence.md#ev-docs-1215)

## Сводка сверки 15 декабря

| Участок | Что подтверждает код | Что остаётся проверить |
| --- | --- | --- |
| [TLS-ACK](#tls-ack) | ACK, входящие данные, закрытие и тайм-аут разделены. | Прикладной результат конкретного клиента и адресное объяснение сбоя. |
| [DISC-VERDICT-FALLBACK](#disc-verdict-fallback), [DISC-PROPS-GATE](#disc-props-gate) | Вердикт ограничивает общий перебор. Для вопросов о свойствах проверяются транспорт, исход и наличие измеренного варианта. | Выигрыш на сопоставимом холодном запуске. |
| [DISC-CLUSTER-REUSE](#disc-cluster-reuse), [DISC-SINGLE-PROOF](#disc-single-proof) | Выбор учитывает кластер и прежнее представление ключа. Уровень записи зависит от источника подтверждения. | Новая цель требует своего измерения. |
| [DISC-IPV6-PREFERENCE](#disc-ipv6-preference) | Общее решение для SYN присутствует, в шаблоне выключено. | Отдельный полевой опыт с рабочим IPv6 и видимыми ответами A и AAAA. |
| [DISC-DISCORD-ROLE](#disc-discord-role) | См. изменения для [стрима](evidence.md#ev-discord-stream-38) и [голоса](evidence.md#ev-discord-voice-39). | Не распространять замеры Cudy OpenWrt на Keenetic и другие сети. |
| [TG-MEDIA-STALL](#tg-media-stall) | Проверки маршрута и тайм-аут передачи разделены. | Скорость фактического файла и повтор после отказа в том же DC. |
| [PANEL-UI](#panel-ui) | Просмотр на Keenetic и OpenWrt отделён от прав управления. | Фактические адреса, настройки и заголовки конкретного VPN или прокси. |

## Оглавление

- [Метод сверки](#method)
- [Классификация и открытые вопросы](#status-open) — [TLS](#tls-ack), [классификация](#class-audit), [Discovery](#disc-generic), [Telegram](#tg-wss-fingerprint)
- [Частично реализовано](#status-partial) — [браузерный TLS](#tls-client-proof), [IPv6](#disc-ipv6), [Discord](#disc-discord-role), [платформы](#plat-doh3)
- [Реализовано](#status-done) — [удержание памяти](#mem-lifetime), [веб-панель](#panel-ui), [TCP/TLS](#tls-multicut), [ранний выбор](#disc-group), [firewall](#plat-firewall), [NFQUEUE](#nfq-measure), [аватарки YouTube](#yt-avatar)
- [Требует проверки](#status-verify) — [полевая матрица](#verify-matrix), [видеосерверы и TCP](#verify-video-source), [PPE/FastNAT](#plat-ppe), [ресурсные замеры](#verify-nfq)
- [Отклонено](#status-rejected) — [TCP-окно](#reject-wssize), [жёсткие бюджеты](#reject-budget), [широкое обобщение](#reject-unverified)

<a id="method"></a>

## Метод сверки

- **Открыто** — остаётся вопрос, указанный в записи. **Частично реализовано** — часть механизма работает, границы указаны в находке. **Реализовано** — механизм или исправление есть в коде. **Требует проверки** — для вывода нужны дополнительные стендовые или полевые результаты. **Отклонено** — прежний вариант отменён либо исключён из принятой архитектуры.
- Сопоставляйте исход клиента отдельно от `APPLIED`, TCP ACK, TLS/QUIC и полного обмена приложения. Проверяйте контекст адреса, порта, семьи IP, транспорта и профиля. При сравнении базовый и новый запуск должны иметь одинаковые нагрузку и исходный каталог. [BlockCheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md) · [Исторические источники и ограничения](evidence.md#ev-w1-35)
- Идентификаторы находок постоянны. Для нового аудита обновляйте запись и её статус здесь, а источники, условия испытания и измерения добавляйте в соответствующий раздел [evidence.md](evidence.md#ev-method). Для измерений указывайте Git SHA, платформу, сборку, состояние каталога и границу между проверенным исходом и гипотезой.

<a id="status-open"></a>

## Классификация и открытые вопросы

В этом разделе сохранены связи между исходными находками и принятыми решениями. Исправленные пункты отмечены в заголовках и сводке.

<a id="tls-ack"></a>

### TLS-ACK · Различение ACK и ответа реализовано

**Исходная проблема 10 декабря.** Читаемость сокета могла засчитываться как ACK без разбора ответа. В `a98a26a` эта ветка различает четыре исхода. Поступление данных требует дальнейшего разбора TLS. [Код пробы](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/response.rs#L1171) · [W1 №3](evidence.md#ev-w1-09) · [W2 №4](evidence.md#ev-w2-25) · [CLS-15](evidence.md#ev-cls-15) · [Стенд A/B](evidence.md#ev-w1-23)

**Реализовано 11 декабря.** Проба теперь возвращает `Acked`, `Replied`, `Closed` или `NotAcked`: перед проверкой `TIOCOUTQ` она читает сокет через `MSG_PEEK|MSG_DONTWAIT` и `SO_ERROR`, а после опустевшей очереди даёт ответу окно 100 мс. Классификатор оставляет `Response` только для чистого `Acked`; при `Replied`/`Closed` ставит `Inconclusive` с отдельной причиной, чтобы не объявлять фильтр ответа при реальном TLS-ответе или RST. Тесты на loopback: accept+reply → `Replied`, accept+shutdown → `Closed`, accept+чтение без ответа → `Acked`; тесты классификатора для `Replied`/`Closed` прошли на aarch64. Целевой A/B предыдущей сборки и кандидата на YouTube дал по 2/3 видео у обоих; матрица в тот период была искажена внешними тайм-аутами. [W2 №4](evidence.md#ev-w2-25)

<a id="tls-address-response"></a>

### TLS-ADDRESS-RESPONSE · Адресный отказ после ACK

Классификатор уже может вернуть `Verdict::Response` после ACK ClientHello, но в этой ветке итоговый `address_failure` выставляется для `Verdict::Address`. Отдельное доказательство фильтра ответного направления и проверка другого адреса остаются предметом исходной находки. Контроль с тем же IP помогает отделить адресный случай от имени. До проверки повтор на другом адресе остаётся гипотезой восстановления. Уточнение 10 декабря: `known_plans_allowed` закрывает известные планы, а общий `FallbackQueue` в `main.rs:24854-24857` теперь требует `content_bypass_allowed`, поэтому `Response` больше не получает до 49 бесполезных кандидатов. Адресное переключение после `Response` и повтор через 45 с остаются открытой частью находки. [Ветка классификатора](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/classify.rs#L2611) · [Результат Discovery](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L31698) · [Fallback с гейтом](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L24854) · [W2 №2](evidence.md#ev-w2-23) · [CLS-01](evidence.md#ev-cls-01) · [CLS-18](evidence.md#ev-cls-18)

**Проверка 11 декабря.** Кандидат с отдельным `address_response` и address switch прошёл юнит-тесты, но A/B в одном окне ухудшил матрицу: Discord UI 1/3 против 2/3, LinkedIn 1/3 против 3/3, Facebook 1/3 против 3/3, Rutor.info 1/3 против 2/3 при улучшении YouTube video 3/3 против 1/3. Изменение откатано и не опубликовано; патч сохранён локально, находка остаётся открытой. [CLS-23](evidence.md#ev-cls-23)

<a id="tls-http-status"></a>

### TLS-HTTP-STATUS · Полный HTTP-ответ и доступность ресурса

Обычный HTTPS fetch может отметить полный ответ со статусом от 200 как `application_verified` после исключения известных заглушек и дополнительных проверок. В профильных путях применяются собственные критерии, в том числе 200/206 для ресурса и WebSocket-ответ для соответствующей проверки. Исторический 400/404 бывает свидетельством живого HTTP на служебной точке, а 503 может означать недоступность пользовательского ресурса при рабочем TLS и применённом плане. Критерий приёмки — различать протокольный результат, ожидаемый ответ и пользовательский отказ в зависимости от ресурса. Уточнение 10 декабря: существующий тест `fetch.rs:7180-7186` прямо утверждал `403 → application_verified`; на direct-clear пути полный 401/403/407/429/5xx получил длительный отдых вместо повтора через 15 с (`r2o_discovery_settle_direct_http`). **Реализовано 11 декабря:** в candidate path полный 4xx/5xx теперь даёт `R2oRequestPageLevel::ProtocolResponse`, `application_verified=false` и не запускает повтор бюджета пакетов; 2xx/3xx/101 остаются прикладными уровнями по прежним правилам. Тест `complete_4xx_is_protocol_response_not_application` и все 69 `fetch::tests` прошли на aarch64. [Обработка статуса](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/fetch.rs#L2831) · [Прямой HTTP-исход](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6050) · [W2 №5](evidence.md#ev-w2-26) · [CLS-02](evidence.md#ev-cls-02) · [CLS-18](evidence.md#ev-cls-18) · [CLS-22](evidence.md#ev-cls-22) · [Результаты A→B](evidence.md#ev-gt-05) · [HTTP/3 и RPDB](evidence.md#ev-pl-08)

<a id="tls-short-hello"></a>

### TLS-SHORT-HELLO · Контроль короткого ClientHello при малом TCP-окне

ACK-проба отправляет переданный ClientHello, а ветка `NotAcked` не выполняет специальную вторую пробу с коротким профилем. В отчёте сравнивались modern 1 530 байт и окно порядка 1 448 байт. Приёмка требует отдельного стенда с малым окном и проверки, что различимы большой ClientHello, полное молчание и валидный TLS-ответ. Разрез TLS-записи по префиксу рассматривается в [TLS-PREFIX](#tls-prefix). [ACK-классификация](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/classify.rs#L2611) · [W2 №6](evidence.md#ev-w2-27)

<a id="class-audit"></a>

### CLS-AUDIT · Углублённый аудит классификации и выбора планов

Отдельный отчёт: [classification-plan-selection-2026-12-10.md](classification-plan-selection-2026-12-10.md). Проверены Wiki, дерево `Verdict`, `ResultKind/Evidence`, выбор известных планов, групп, sibling, property-вопросов, fallback, объёмной проверки, HTTP-подтверждения и обучения. Ниже — новые находки и уточнения; источники и сценарии — в [CLS-00…CLS-17](evidence.md#ev-cls-00).

**Вывод по `a98a26a`.** Выбор общего перебора зависит от вердикта. Ключ группы включает кластер. При первом сохранении различаются клиентская и пробная привязки. Остаётся различать полный HTTP-ответ и пригодность полученного ресурса. См. [TLS-HTTP-STATUS](#tls-http-status).

**Реализация 10 декабря.** Ветка перебазирована на `origin/main` `3a23e8d`, собрана и развёрнута замена существующих файлов `r2o-20261210-audit`: controller SHA-256 `24721083…db3e71` (9 033 720 байт), datapath SHA-256 `58395dac…76e5ca` (1 853 160 байт). Исходные бинарники сохранены в локальной резервной копии; временные файлы на роутере удалены. Проверки: `content_bypass_gate_rejects_terminal_verdicts`, `direct_http_proof_requires_a_complete_response_for_the_measured_endpoint`, `partial_finish_retry_matches_donor`, `groups::tests::cluster_scopes_group_votes_and_zero_is_wildcard`, `r2o_fallback::tests::fallback_plans_match_donor`, `r2o_fallback::tests::fallback_queue_batches_and_tried_hashes_match_donor` — все прошли на aarch64. Холодная матрица 3×: YouTube video 1/3 → 2/3 (в успешных прогонах первый кадр и 12 с стабильного воспроизведения), LinkedIn 2/3 → 3/3, YouTube home 2/3 → 3/3, probes 691 → 390, targets 71 → 89, plans 9 → 6. Rutracker, Rutor.info и Instagram дали 2/3 из-за одновременного внешнего замедления во втором прогоне; первый и третий прогоны открыли их за 1,9–2,7 с. После перезапуска R2O повторный контрольный прогон открыл все обязательные ресурсы, кроме внешне недоступных x.com и ntc.party. Discord voice/stream требует авторизованной сессии и в этом цикле не проверен. [TLS-HTTP-STATUS](#tls-http-status) закрыт частично: полный 401/403/407/429/5xx на direct path получает 10-минутный отдых вместо 15-секундного цикла; проверка candidate path для 4xx остаётся открытой. [Результаты](evidence.md#ev-cls-18)

**Продолжение 11 декабря.** Добавлен мост старого `cluster_id` для обновления без очистки каталога, сохранение групп без копии наблюдений (−9 % выделений и −3…4 % времени записи на aarch64), `LocalAddress` для loopback/unspecified и различение `Replied`/`Closed` в hello-ack. Сводная сборка `r2o-20261211-audit2` развёрнута; три прогона матрицы и контроль после перезапуска попали во внешнюю деградацию с 30-секундными тайм-аутами на ресурсах, которые проходили раньше, при CPU 3 % и NFQUEUE без drops. Поэтому матрица не используется как доказательство регрессии; юнит- и сокетные тесты прошли. [CLS-19](evidence.md#ev-cls-19) · [CLS-20](evidence.md#ev-cls-20) · [CLS-21](evidence.md#ev-cls-21)

<a id="disc-verdict-fallback"></a>

#### DISC-VERDICT-FALLBACK · Ограничение перебора по вердикту реализовано

`Address`, `Response`, `Unreachable`, `Clear`, `NoQuic` и `LocalAddress` больше не запускают generic `FallbackQueue`: `content_bypass_allowed` вычисляется из вердикта (`r2o_discovery_content_bypass_allowed`, `main.rs:30109`), а блок fallback (`main.rs:24854-24857`) требует этот флаг. Для терминальных вердиктов остаётся адресное действие или пауза. Юнит-тест `tests::content_bypass_gate_rejects_terminal_verdicts` на aarch64 прошёл. [Fallback](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L24854) · [Предикат](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L30109) · [CLS-01](evidence.md#ev-cls-01) · [CLS-18](evidence.md#ev-cls-18)

<a id="disc-cluster-reuse"></a>

#### DISC-CLUSTER-REUSE · Выбор группы учитывает `cluster_id`

`matching_domain_group` теперь заполняет `cluster_id` через `cluster_id_for_endpoint` (`main.rs:6470-6502`); `GroupKey::fits` (`catalog.rs:411-441`) по-прежнему считает 0 wildcard для старого каталога. Группа cluster7 больше не совпадает с целью cluster8, если у цели есть собственный ненулевой кластер. Тест `groups::tests::cluster_scopes_group_votes_and_zero_is_wildcard` прошёл. Это уточняет статус [DISC-GROUP-CLUSTER](#disc-group-cluster): голосование и выбор теперь используют одну область. [Ключ выбора](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6470) · [fits](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/catalog.rs#L427) · [CLS-03](evidence.md#ev-cls-03) · [CLS-18](evidence.md#ev-cls-18)

**Уточнение 11 декабря.** Коммит `40b5904` нормализовал форму в `cluster_id_for_endpoint`, но каталог, записанный предыдущей сборкой, хранит старый ID, вычисленный по raw-форме. При загрузке группы пересобираются из наблюдений и старый ID не пересчитывался, поэтому группа могла не найтись на первом SYN после обновления без очистки. Добавлено необязательное поле `cluster_id_legacy` и мост в `GroupKey::fits`: новая цель принимает старый ID только той же подсети и профиля, соседняя подсеть — нет. Тесты `catalog::legacy_cluster_id_bridges_old_context_records_without_cross_subnet_leak` и `catalog::restored_old_cluster_group_matches_same_subnet_but_not_neighbour` прошли на aarch64. Живая проверка: синтетический каталог с тремя наблюдениями `*.example.org` и старым ID `1556848046` загружен без очистки, `knowledge.groups` стал `1` с этими тремя evidence; после проверки возвращён реальный каталог. [CLS-19](evidence.md#ev-cls-19)

<a id="disc-single-proof"></a>

#### DISC-SINGLE-PROOF · Уровень зависит от происхождения подтверждения

**Историческое поведение до 11 декабря.** В исходной проверке новая привязка всегда получала `level: 3` (`discovery.rs:1925-1941`). Подтверждение выходит по первому `Verified` (`main.rs:13680-13685`), а `r2o_confirm_discovery_outcome` принимает один полный `Application` (`main.rs:11832-11843`). Существующие `R2O_DISCOVERY_CANDIDATE_VERIFY_RETRIES` и `verified_by` не требуют второго независимого успеха. Для «через раз» и ложного 403 это слишком сильная уверенность; критерий — предварительный level 2 до второго успеха или клиентского подтверждения. [Подтверждение](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L12355) · [Привязка](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/discovery.rs#L2108) · [CLS-04](evidence.md#ev-cls-04)

**Реализовано 11 декабря.** Новая probe-привязка создаётся с `level: 2`; второе подтверждение поднимает её до `level: 3`. `has_usable_binding`/`has_usable_profile_binding` не считают уровни 1/2 пригодными, поэтому предварительная привязка не подавляет поиск и не применяется как сильная. Клиентский вход (`input=1`) и `verified_by=2` сразу дают `level: 3`; replay-only (`verified_by=6`) остаётся предварительным и в безымянной коробке удаляется при одном успехе. Все 89 `discovery::tests` прошли на aarch64, включая `provisional_binding_promotes_after_second_confirmation`. [CLS-24](evidence.md#ev-cls-24)

**Быстрый путь 11 декабря (p04k).** Точная привязка уровня 2 снова применяется к первому SYN и ставится в runtime, если для той же формы и профиля нет сильной привязки; уровень доказательства при этом не повышается. Если точная привязка подтверждена только повторным рукопожатием, Discovery предпочитает общий план с большим числом независимых целей. Неизвестный TCP-профиль цели больше не отбрасывает известную привязку. Пользователь подтвердил на p04k быструю загрузку и буферизацию YouTube. [CLS-28](evidence.md#ev-cls-28)

<a id="disc-props-gate"></a>

#### DISC-PROPS-GATE · Вопросы о свойствах разрешены при доступном raw

`props_eligible` больше не требует `!search_owned` (`main.rs:31688-31691`): при `Opaque`, TCP и отсутствии измеренного плеча property-вопросы разрешены и при доступном raw. Это даёт шанс синтезировать план за 5 вопросов + 1 кандидат вместо 49-плечевой лестницы. Изменение проверено общей матрицей (probes 691 → 390); отдельный счётчик property-проб пока не добавлен. [Гейт](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L31688) · [CLS-05](evidence.md#ev-cls-05) · [CLS-18](evidence.md#ev-cls-18)

<a id="cls-secondary"></a>

#### Второй уровень

| ID | Находка | Статус |
|---|---|---|
| <a id="disc-transport-local"></a> **DISC-TRANSPORT-LOCAL** | `dial_probe_target_mode` заворачивает локальные `ENETUNREACH`/`EMFILE`/`EACCES` в `Transport`, классификатор ставит `Unreachable`. Разделены `NoRoute`/`Local`/`Transport`; `LocalFailure` не запускает поиск и 15-секундный повтор. [CLS-07](evidence.md#ev-cls-07) | реализовано 11.12, проверено на p04g |
| <a id="disc-fallback-ladder"></a> **DISC-FALLBACK-LADDER** | Очередь допускала до 53 индексов (4 chunk + 49 не-chunk) и запускалась без ранней остановки. Решение: не удалять, а оставить fast 8 и deep 8–12 только для `Opaque`/`Inconclusive` после property/рецепта. Реализовано 11.12: запасной перебор ограничен 8 быстрыми и 8 deep (16), а полный ответ TLS на полный ClientHello завершает поиск прямым путём. Чистая серия b48de73 дала YouTube/Discord/x.com 2/3, Rutracker и Facebook 1/3; холодный первый SYN закрыт зональным выбором в p06m. [Раздел 11 отчёта](classification-plan-selection-2026-12-10.md#cls-fallback49) · [CLS-17](evidence.md#ev-cls-17) · [CLS-30](evidence.md#ev-cls-30) | реализовано 11.12; серия p06m принята: Rutracker 2/3, Facebook 3/3 |
| <a id="disc-fallback-cost"></a> **DISC-FALLBACK-COST** | Полный запасной перебор до 49 плеч в p06q увеличил первый холодный прогон до 1264 проб против 328 в p06l, не добавив подтверждённого обязательного ресурса. Решение: deep-режим откатан до 16 плеч, исправление тайм-аута семейной пробы сохранено. [CLS-35](evidence.md#ev-cls-35) | откатано 12.12; cold с IPv4-предпочтением 819/1362/1588, 49 плеч не подтверждены |
| <a id="disc-cold-syn-order"></a> **DISC-COLD-SYN-ORDER** | На пустом каталоге первый SYN-кандидат fake-badsum иногда даёт `ERR_SSL_PROTOCOL_ERROR` (Discord/x.com), а pad64/decoy/seqshift/fake-between чинят одни цели и ломают другие (YouTube или Meta). Один универсальный первый кандидат не подтверждён; нужен адаптивный выбор по зоне/адресу, а не перестановка общей лестницы. [CLS-30](evidence.md#ev-cls-30) · [CLS-32](evidence.md#ev-cls-32) | реализовано 12.12, серия p06m принята: Rutracker 2/3, остальные обязательные 3/3, ntc.party — DNS-политика, отложено по решению пользователя, см. DISC-DNS-ENDPOINT |
| <a id="disc-ru-direct"></a> **DISC-RU-DIRECT** | После сбоя прямого HTTPS российская цель могла вернуться в подбор. В `717272a` исключения по имени и IP проверяются до замера, при переносе и сохранении плана. Строгий пропуск РФ включён по умолчанию. [Первоначальная проверка CLS-33](evidence.md#ev-cls-33) · [Привязки и исключения](evidence.md#ev-exclusions-1214) | Проверено на ПК 14.12. Повторная полевая проверка открыта. |
| <a id="disc-saved-address-silent"></a> **DISC-SAVED-ADDRESS-SILENT** | При молчании нейтрального ACK на сохранённом адресе Discovery завершался без триггерных проб, хотя TCP-данные могли срезаться. Решение: `Silent` больше не терминален, запускается полный подбор; при отсутствии плана адрес учитывается как отказавший. [CLS-34](evidence.md#ev-cls-34) | реализовано 12.12, проверено на p06n |
| <a id="disc-dns-policy"></a> **DISC-DNS-POLICY** | `127.0.0.1`/`0.0.0.0` теперь дают `LocalAddress` без TCP-проб и повтора 15 с; тест на оба адреса прошёл. [CLS-08](evidence.md#ev-cls-08) | реализовано 11.12, проверено |
| <a id="disc-dns-endpoint"></a> **DISC-DNS-ENDPOINT** | Политика Cloudflare Gateway может вернуть для имени посторонний адрес, хотя каталог уже содержит проверенный endpoint. TCP-план не меняет адрес назначения: `ntc.party` с `203.0.113.48` отдаёт 200, с policy-адресом `203.0.113.49` — сброс. Нужен локальный pin проверенного endpoint (по образцу Meta DNS) или allow в Gateway; до решения имя остаётся недоступным. [CLS-35](evidence.md#ev-cls-35) | отложено 12.12 по решению пользователя: `ntc.party` и `ru-board` исключены из текущей приёмки как внешние DNS/TLS-ограничения |
| <a id="disc-ipv6-preference"></a> **DISC-IPV6-PREFERENCE** | На dual-stack браузер выбирает AAAA для Instagram, Facebook и Rutracker и получает `ERR_CONNECTION_RESET`/тайм-аут, хотя IPv4 отдаёт 200; с `--disable-ipv6` оба логина проходят. В каталоге для этих имён есть только IPv4-привязки. Нужно учить IPv6-endpoint и план или явно предпочитать IPv4 для имён без IPv6-доказательства. [CLS-36](evidence.md#ev-cls-36) | OpenWrt DNS-путь проверен 12.12: `dnsproxy.global.ipv6_disabled=1`, холодная серия 3/3, post-restart 3/3. В `main` добавлен общий p06s `R2O_IPV4_PREFERENCE=1` (ранний preflight отбрасывает IPv6 SYN при A-ответе); сам drop и Keenetic требуют проверки по [чеклисту](ipv4-preference-verification-2026-12-12.md). `ndmc` публикует только IPv4, глобального AAAA-фильтра в R2O нет |
| <a id="disc-address-clear"></a> **DISC-ADDRESS-CLEAR** | Адресный `Clear` возвращается до HTTP/объёма (исходный срез от 10 декабря), сертификат и ALPN не проверяются. [CLS-09](evidence.md#ev-cls-09) | открыта |
| <a id="disc-control-single"></a> **DISC-CONTROL-SINGLE** | Одно контрольное имя `disk.rzd.ru`, в full-семантике достаточно одного прохода. [CLS-10](evidence.md#ev-cls-10) | открыта |
| <a id="disc-quic-initial"></a> **DISC-QUIC-INITIAL** | При ответе VN и молчании Initial возможен `NoQuic`. Причину молчания нужно устанавливать по трассе и повторным проверкам. [CLS-11](evidence.md#ev-cls-11) | открыта; ложное «Initial молчит» из-за ответов вне NFQUEUE устранено |
| <a id="disc-quic-handshake-stall"></a> **DISC-QUIC-HANDSHAKE-STALL** | Initial отвечает, но рукопожатие не завершается. Два прямых HTTP/3-опыта, затем совместимые подтверждённые рецепты каталога, затем подбор; для этой ветки нужен полный HTTP/3-ответ без пропусков и точный APPLIED. [CLS-31](evidence.md#ev-cls-31) | реализовано 12.12, проверено юнит/сборка; поле открыто |
| <a id="disc-negative-proof"></a> **DISC-NEGATIVE-PROOF** | Проверялось 7-дневное подавление плана после `no-server-response`; `HttpSearchOutcome.evidence` идёт только в диагностику, история `Outcomes` не меняется. Гипотеза отклонена. [CLS-12](evidence.md#ev-cls-12) | отклонена |
| <a id="tls-clear-confirm"></a> **TLS-CLEAR-CONFIRM** | `confirm_clear` есть, но production его не включает; `Clear` — только 3/3. [CLS-13](evidence.md#ev-cls-13) | открыта |
| <a id="disc-binding-address"></a> **DISC-BINDING-ADDRESS** | У именной привязки есть `endpoint`, однако адрес не входит в ключ совпадения при обновлении записи. Проверяйте фактический IP, профиль и семейство при смене адреса. [CLS-14](evidence.md#ev-cls-14) | открыта |
| <a id="disc-cluster-migration"></a> **DISC-CLUSTER-MIGRATION** | После `40b5904` старый `cluster_id` контекстной формы не пересчитывался при загрузке; группа могла потеряться на первом SYN. Добавлен `cluster_id_legacy` только для той же подсети и профиля. [CLS-19](evidence.md#ev-cls-19) | реализовано 11.12, проверено |
| <a id="disc-catalog-copy"></a> **DISC-CATALOG-COPY** | До исправления сохранение и пересборка дважды копировали наблюдения `DomainState`. Группы пересобираются по ссылкам без изменения формата: на aarch64 выделения −9 %, время записи −3…4 %, пик RSS без изменений. [CLS-20](evidence.md#ev-cls-20) | реализовано 11.12, проверено aarch64 |
| <a id="disc-healthy-replay"></a> **DISC-HEALTHY-REPLAY** | Одиночный replay handshake в безымянной коробке закреплял здоровый домен в обходе. Такие привязки удаляются при загрузке и при повторном replay без второго подтверждения; домены не хардкодятся. [CLS-25](evidence.md#ev-cls-25) | реализовано 11.12, проверено |

#### Открытые находки: причины

- **DISC-IPV6-PREFERENCE / OpenWrt и Keenetic** — на OpenWrt измеряли фильтрацию AAAA самим dnsproxy. В `a98a26a` флаг `R2O_IPV4_PREFERENCE` управляет решением для IPv6 SYN в ранней проверке TCP 443. В [чек-листе](ipv4-preference-verification-2026-12-12.md) описано, как отличить эти случаи.
- **DISC-ADDRESS-CLEAR** — адресный `Clear` возвращается до HTTP/объёма и сертификата. Изменение затрагивает семантику адресного отказа и уже приводило к ухудшению матрицы; нужен отдельный A/B с адресным переключением.
- **DISC-CONTROL-SINGLE** — используется одно контрольное имя `disk.rzd.ru`; для full-семантики нужен второй контроль и полевой прогон. Низкий приоритет относительно рабочей матрицы.
- **DISC-QUIC-INITIAL** — ложное «Initial молчит» из-за ответов вне NFQUEUE устранено; оставшаяся часть требует полевого QUIC-замера с видимостью Initial/ответа.
- **DISC-QUIC-HANDSHAKE-STALL** — код реализован и проверен юнит/сборкой; полевая приёмка ждёт полного HTTP/3-ответа без пропусков и точного APPLIED.
- **TLS-CLEAR-CONFIRM** — `confirm_clear` есть, но production его не включает; нужен критерий 3/3 и оценка риска ложного Clear.
- **DISC-BINDING-ADDRESS** — name-привязка хранит endpoint, но не IP/кластер; план всё ещё применяется ко всем адресам имени. Нужна ограниченная область привязки и A/B.
- **DISC-DNS-ENDPOINT / ru-board** — отложено по решению пользователя: внешняя DNS-политика и TLS-слой, не исправляются TCP-планом R2O.

<a id="disc-generic"></a>

### DISC-GENERIC · Перенос между независимыми сервисами

`matching_generic_recovery_candidates` фильтрует протокол, семейство, профиль, уровень доказательства и корневой путь. Затем он ранжирует план по числу разных целей и числу успехов. Совпадение регистрируемой зоны или роли для этого fallback не обязательно. Критерии проверки — число лишних проб, доля отвергнутых переносов и независимый прикладной исход новой цели. Порядок переноса sibling и группы описан в [DISC-GROUP](#disc-group). [Generic-кандидаты](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6885) · [W2 №9](evidence.md#ev-w2-30)

<a id="tg-wss-fingerprint"></a>

### TG-WSS-FINGERPRINT · Профиль TLS исходящего WSS Telegram

Для WebSocket указана строка Chrome 131. TLS использует `verifying_rustls_config`, этот конфиг применяется и в `cf_h2`. Совпадение TLS-отпечатка со строкой агента не доказано. Фактическое влияние требует сравнения TLS-профилей на контролируемом стенде и повторных обменов MTProto через тот же маршрут. [Клиент WSS](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-telegram/src/ws_client.rs#L683) · [CF H2](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-telegram/src/cf_h2.rs#L47) · [W2 №7](evidence.md#ev-w2-28)

<a id="tg-media-stall"></a>

### TG-MEDIA-STALL · Пауза передачи медиа через CF

**Сверка `a98a26a`.** Различайте отказ при открытии и паузу после выбора канала. В [`connect` и `cf_tiers`](../../crates/r2o-telegram/src/routing.rs) режимы `Require443` и `Require5222` завершаются при неудаче точного Worker. Для обычной цепочки доступен резерв через CF Proxy. После начала передачи смена маршрута требует нового соединения. Для сравнения сохраните [попытки и счётчики одной сессии](../telegram-cloudflare/README.md#как-проверить-резервный-маршрут).

`MEDIA_RESPONSE_TIMEOUT` равен 20 с. Сторож прогресса различает отправку и отсутствие входящих данных и фиксирует `media_stall`. Гипотеза о зависании на 16 КБ и выигрыш от раннего переключения маршрута требуют сравнения на отдельном стенде с передачей файла 3,5 МБ. Предложенное в отчёте разбиение требует проверки целостности обмена MTProto. [Тайм-аут и телеметрия](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-telegram/src/bridge.rs#L637) · [W2 №8](evidence.md#ev-w2-29)

<a id="status-partial"></a>

## Частично реализовано

<a id="tls-client-proof"></a>

### TLS-CLIENT-PROOF · Снимок браузерного ClientHello и доказательство от клиента

Есть специализированная ветка повторения снятого ECH ClientHello с `r2o_verify_tls_replayed_client_hello` и уровнем рукопожатия. Другие кандидаты продолжают использовать штатный активный verifier. Полный HTTPS-обмен локального verifier и результат исходной клиентской сессии имеют самостоятельные уровни доказательств. Для закрытия находки нужен контролируемый тест, где выбор зависит от браузерного профиля, и сравнение `verified_by` с результатом реального клиента. [Ветка replay](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L13311) · [W2 №1](evidence.md#ev-w2-22) · [Результаты ECH](evidence.md#ev-w1-37)

<a id="disc-ipv6"></a>

### DISC-IPV6 · Адресное применение IPv6

Ограничение старого `find_family` всё ещё в коде, но по нему нельзя судить обо всех IPv6-путях. Пакетный поиск через `find_target` принимает адрес и семейство, а точные адресные пробы IPv4/IPv6 имеют тесты. Покрытие старой обёртки и полного LAN-цикла с холодным каталогом различается. Приёмка требует отдельного IPv6-потока с проверкой адреса и порта, записи привязки и повторного полного ответа после перезапуска. [Пакетный поиск](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/control.rs#L1028) · [Ограниченная обёртка](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/control.rs#L3228) · [W1 №5](evidence.md#ev-w1-11) · [Сценарии IPv6](evidence.md#ev-pl-11)

<a id="disc-discord-role"></a>

### DISC-DISCORD-ROLE · Updates, API, Gateway, voice и stream

**Уточнение платформы.** В [CLS-38](evidence.md#ev-discord-stream-38) и [CLS-39](evidence.md#ev-discord-voice-39) использован Cudy WBR3000UAX v1 с OpenWrt 25.12.6. Изменения `655ef36` и `a9d8921` относятся к ранней обработке соединения и первым пакетам Discovery. Для приёмки нужны фактические голос и стрим, включая обратное направление.

У Gateway и голосового WebSocket есть отдельные прикладные проверки, у голосовых endpoint — отдельный подбор. Обычный семейный поиск сохраняет перенос по совпадению марки сервиса между `discord.com` и `discord.gg`, поэтому различение всех ролей зависит от пути. Приёмка должна охватывать обновления, API, Gateway и авторизованный голос с двусторонним обменом, а также стрим отдельно. [Проверка WebSocket](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/fetch.rs#L2527) · [Семейный выбор](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L7385) · [W1 №7](evidence.md#ev-w1-13) · [Проверка активного медиапотока](evidence.md#ev-w1-28)

**Полевой тест 12 декабря.** После очистки каталога новый голосовой поток Discord не получал ответов, но старый поток к тому же серверу имел ответы. Проверка доступности сравнивала только клиентский IP и сервер, поэтому ошибочно считала новый поток рабочим и не ставила временный план. Исправление сверяет ещё и клиентский порт. В холодном прогоне временный план после этого установился, однако видео появилось примерно через 1–2 минуты: отдельного плана `rtc-1.example.org` в пустом каталоге не было. Добавлен перенос подтверждённого Discord media-плана между обычной формой TLS 1.3 и ECH; юнит-тест проходит. Браузерный запрос к `rtc-1.example.org` после удаления точной привязки получил HTTP 520, то есть TLS прошёл, но это ещё не доказывает сокращение холодного Discord-стрима. Тёплый каталог открывает стрим сразу; полевая проверка моста остаётся. [CLS-37](evidence.md#ev-discord-client-flow)

**Полевой тест 14 декабря.** Холодный Go Live занимал 60,2 с, затем 34,9 с: первый SYN к `*.discord.media` на 443 перехватывался ранним TCP-preflight без установки плана, а discovery-only план для стримового UDP ставился только после первого Discovery и не покрывал первый пакет нового endpoint. Теперь SYN RTC-узлов сразу получает подтверждённый медиаплан, а для клиента с голосовым потоком 50000–50099 заранее держится дикая discovery-only привязка на стримовых портах 19294–19344; повторные Discovery тоже переприменяют план. В полевом прогоне 14 декабря после `clear-found` время от нажатия Go Live до первого RTP составило 1 794,4 мс, IP Discovery занял 66,3 мс, оба RTC WebSocket открылись штатно, чёрного экрана у зрителя не было. [CLS-38](evidence.md#ev-discord-stream-38)

**Полевой тест 14 декабря: вход в голос.** Вход в голосовой канал на холодном каталоге раньше занимал около 13,5 с: первый Discovery к `203.0.113.67:50001` уходил без плана, ТСПУ помечал поток, и клиент ждал 10-секундный таймаут перед переподключением. Теперь клиент на IPv4 получает дикую discovery-only привязку по ClientHello `*.discord.media` ещё до первого UDP Discovery; она действует на точные запросы Discord IP Discovery на голосовых портах 50000–50099 и стримовых 19294–19344, продлевается при активном голосовом потоке и не затрагивает обычные STUN, RTP и другие порты. После ответа сервера сохраняется точная endpoint-привязка. В полевом прогоне на OpenWrt голосовой Discovery прошёл с первой попытки за 87 мс, состояние `connected` наступило через 211 мс после `identifying`; стрим подключился через 1 439 мс после нажатия Go Live. 10-секундных таймаутов и регрессии обычного voice join не было, пользователь подтвердил мгновенный вход. [CLS-39](evidence.md#ev-discord-voice-39)

**Полевой тест 15 декабря: SYN-пробы и поздний discovery-план.** После утреннего развёртывания вход в голос иногда снова ждал 10,5 с: обычный `HelloEvent` с SNI приходил с `tcp_client_is_low=None`, и дикая discovery-привязка не ставилась до первого UDP Discovery. Одновременно временные SYN-пробы именованных целей удалялись из датапата по ключу выбора кандидата вместо endpoint, таблица проб забивалась, новые SYN-пробы получали `ACK_NO_ROOM` (reason 2), и новый стримовый узел `c-fra21-a3c67ffd.discord.media:2096` не получал план, из-за чего стрим зависал и переподключался около 1,5 минуты. Исправлены `probe_host` для удаления проб, определение стороны потока при `tcp_client_is_low=None` и ранняя установка wildcard-плана по SYN к RTC WebSocket до ClientHello. После `S99r2o clear-found` 15 декабря все 61 endpoint-проба получили `ack ok`, случаев `ACK_NO_ROOM` нет; голосовой Discovery прошёл за 67 и 53 мс с первой попытки, стрим от `stream connection opening` до первого кадра — 714 мс (от `watch requested` 1 048 мс), 10-секундных таймаутов нет, пользователь подтвердил быструю загрузку. [CLS-40](evidence.md#ev-discord-syn-probe-40)

<a id="disc-fast-deep"></a>

### DISC-FAST-DEEP · Быстрая проверка, глубокий поиск и их наблюдаемость

Ранняя семейная проверка и отдельный preflight существуют. Предложенная общая схема P1 с лимитом 10–12 проб, бюджетом 6–8 с, единым допуском deep-фазы по `Inconclusive` и пользовательскому потоку в таком виде не подтверждена. В текущих метриках есть `time_to_first_plan_ms` и показатели семейного и группового опыта. Исторический список дополнительно требовал `deep_search_rate`, `freeze_suspected`, `address_switch` и распределение числа проб. Для оценки сравнивайте первый план, фактическое количество проб и пользовательский ответ на том же каталоге. [Тип семейной проверки](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L10612) · [Текущие счётчики](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L17374) · [План P1](evidence.md#ev-w2-42)

<a id="disc-learned-scope"></a>

### DISC-LEARNED-SCOPE · Выученная связь разных суффиксов (E4)

`cluster_id` выделяет сетевой контекст по подсети и параметрам плана. Это реализованная часть предложения. Выбор разных суффиксов обычным семейным путём по-прежнему включает эвристику марки сервиса. Совместное доказательство по CNAME/NS, обратному DNS, отпечатку каталога и истории нового домена остаётся исследовательской частью E4. [Кластер по endpoint](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/catalog.rs#L462) · [Эвристика марки](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6859) · [E1–E6](evidence.md#ev-w2-45) · [S7](evidence.md#ev-w2-14)

<a id="plat-doh3"></a>

### PLAT-DOH3 · Маршрут системного DoH3 по UID

Backend проверяет применимость UID и отслеживает доступность маршрута. В истории есть приостановка lease при потере возможности nft и восстановление остатка TTL после её возвращения. Для legacy заявлено ограничение. Для закрытия нужна проверка системного DoH3 с реальным UID резолвера и обеими семьями IP. [DNS route backend](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform.rs#L861) · [F7](evidence.md#ev-pl-01) · [Полевые условия](evidence.md#ev-pl-09)

<a id="plat-rpdb"></a>

### PLAT-RPDB · Совместимость контекста LAN, зонда и raw

Стенд различил разные next hop при общем интерфейсе и проверил транзитный HTTP/3 с эквивалентным маршрутом. Для несовместимого или неизвестного контекста подтверждение локальной пробы не разносится на LAN. Произвольный ECMP, multi-WAN и физическое переключение WAN остаются отдельной приёмкой. [Маршрутизация](../../crates/r2o-datapath/src/r2o_route.rs) · [F9](evidence.md#ev-pl-01) · [HTTP/3 и RPDB](evidence.md#ev-pl-08)

В `65e7ff8` исправлена интерпретация журнала. Обнаруженный селектор RPDB сам по себе не означает пропуск. Эффективные метки политики, накопительные счётчики потоков и пакетов и причины пропуска пакетов на Keenetic показаны раздельно в журнале и `keenetic.route_scope`. Решение о маршруте осталось прежним. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

<a id="plat-dns-bootstrap"></a>

### PLAT-DNS-BOOTSTRAP · Системный DNS Keenetic при холодном старте

Адаптер читает DNS-конфигурацию, поддерживает числовой bootstrap и сохраняет действующий снимок при неполном ответе NDM. Поздние правки переиспользуют кэш и читают локальный RCI. Нужен полевой повтор с DNS только по именам, недоступным bootstrap и проверкой разных прошивок, включая время восстановления. [Адаптер Keenetic](../../crates/r2o-datapath/src/platform/keenetic.rs) · [RCI и тайм-ауты](https://github.com/t0fox/r2o/commit/4e90bc8) · [F12](evidence.md#ev-pl-01) · [Платформенные прогоны](evidence.md#ev-pl-10)

<a id="status-done"></a>

## Реализовано

<a id="mem-lifetime"></a>

### MEM-LIFETIME · Время жизни поисков, снимков и фонового DNS

Исправлено относительно `4e7d077` в `7ed7e13`, `e224fed` и `856e828`. При отказе и завершении поиска освобождаются временные данные. При повторном замере результат старой попытки удаляется отдельно от состояния продолжающейся задачи. Прямые проверки и подсказки для российских сайтов разделены. Кэши TCP и QUIC в datapath ограничены по времени и объёму. Системные запросы DNS Telegram удерживают слот до возврата из блокирующего вызова. В WARP параллельный запуск следующего DNS и зависание при закрытии H2 не воспроизвелись, добавлены проверки `4db8719`. [Результаты двух серий в QEMU](evidence.md#ev-runtime-lifetime)

<a id="panel-ui"></a>

### PANEL-UI · Навигация, формы и актуальность диагностики

Исправлено в `c7a3d5e` относительно `7ee6b34`. На телефоне поиск доступен в меню «Ещё», а ссылка «К содержимому» сохраняет раздел. В диалоге Workers запоздалый ответ больше не заменяет свежий список, при ошибке чтения сохранение заблокировано. При переходе в «Систему» через меню панель заново читает отчёт и сохраняет сообщение об отказе в управлении сбором после перерисовки. [Проверки панели](evidence.md#ev-panel-ui) · [Браузерный тест](../../crates/r2o-panel/tests/browser.cjs)

В `5a9c321` история CPU хранится в RAM процесса панели до пяти минут. Возврат вкладки загружает реальные отсчёты, граница запуска панели и пропуски не соединяются. Проверено на ПК, включая Chrome и QEMU MIPS BE. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

В `e717873` «Не трогать» различает домен и общий адрес. Импорт TXT сначала обновляет черновик. Карточки CPU и памяти сворачиваются независимо и сохраняют состояние. [Проверки панели и исключений](evidence.md#ev-exclusions-1214).

В `46fd3d0` устранены два воспроизведённых отказа `403` в режиме «Любые сети». Прокси мог убрать сведения о внешнем HTTPS или передать локальный адрес вместо имени панели. Проверены открытие панели, вход по ключу, команды без ключа и повторное закрытие доступа. Полевой прогон через KeenDNS остаётся открытым. [Проверки](evidence.md#ev-panel-keendns)

В `b09a466` в карточке исключений видны количество и тип правил, адреса и комментарии. Поиск и постраничный просмотр работают по всему черновику. Для правок одной записи и импорта TXT используется та же проверка списка на роутере. В «Системе» уточнены условия доступа через VPN и прокси. [Проверки редактора](evidence.md#ev-panel-rule-editor)

В `c33fd06` смена способа входа из LAN сохраняет режим «Доступ из любых сетей». При его отключении прежний ключ теряет силу, а браузер получает подсказку для восстановления доступа. Для ранее настроенного пароля KeenDNS локальный прокси может передать сохранённое имя при замене `Host`. На ПК проверены оба перехода и отказ после отключения. [Проверки доступа](evidence.md#ev-panel-login-change)

В `34631bd` панель исправляет права доверенной копии при чтении, показывает разницу между окончанием сеанса и закрытым доступом и позволяет восстановить вход из терминала. В `7ee6c0f` менеджер распознаёт штатный запрос авторизации при проверке обновления. Проверено на ПК. Причина отказа на конкретном роутере остаётся неподтверждённой. [Проверки восстановления](evidence.md#ev-panel-access-repair)

В `aa580bd` размер панели OpenWrt MIPSEL после исправления доступа вернулся в предел 1 100 000 байт. При объединении снимков панель сравнивает поля рецепта напрямую. Код чтения старого пароля KeenDNS остаётся в сборках с адаптером Keenetic. [Проверка размера и восстановления в QEMU](evidence.md#ev-panel-access-size).

В `ff82754` на Keenetic при обоих выключенных режимах встроенный прокси и отдельная частная подсеть VPN получают только обзор. Наличие явного списка VPN, ключа или отдельного пароля KeenDNS не даёт перейти к анонимному просмотру в обход этих проверок. В режиме «Доступ из любых сетей» смена заголовков прокси при том же адресе узла сохраняет сеанс. На ПК проверены HTTP и HTTPS, в QEMU проверены HTTP-запросы к панели. Для реального KeenDNS и SSTP [остаётся полевая проверка](evidence.md#ev-panel-monitor).

В `079a0bd` красный переключатель «Доступ из любых сетей» даёт полное управление панелью после выбранной проверки входа. Ограничение настроек доступа и токена RCI по локальной сети сохраняется при выключенном переключателе. С полного доступа можно перейти на список VPN одной записью. [Проверены](evidence.md#ev-panel-full-access) сохранение режима при ошибке, отзыв старых сеансов и возврат к просмотру.

В `8809e11` режим просмотра распространён на удалённые подключения по IP, DNS, через VPN и прокси на Keenetic и OpenWrt. При обоих выключенных переключателях ограничение по адресам для обзора снято. Активные списки, сеансы, права локальной сети и прежний пароль KeenDNS проверяются отдельно. Через уже доступный из интернета порт обзор виден без ключа. [Проверки и границы](evidence.md#ev-panel-remote-monitor).

В `1cb4fdb` полный доступ из любых сетей можно включить через `S99r2o panel-access`, когда в браузере доступен только обзор. После подтверждения Enter выдаёт новый ключ, ответ «нет» включает полное управление без ключа. Проверены смена способа входа и возврат к обзору на ПК и в QEMU. [Условия проверки SSH](evidence.md#ev-panel-ssh).

В `442eac9` в режиме «Только просмотр» видны версия запущенной панели и состояние Telegram-прокси. Для «Подключён» нужен ответ Telegram в активной сессии. Удалённый клиент не получает адреса и записи сессий. [Проверка обзора](evidence.md#ev-panel-monitor-telegram).

<a id="tls-multicut"></a>

### TLS-MULTICUT · Многоразрезный TCP-order и ECH

Присутствуют `MultiCutOrder`, формат `recipe_v2` и материализация под новый совместимый вход. План проверяет координаты разрезов, форму и область применения. Исторические тесты кодека до восьми разрезов и unit aarch64 подтверждают генерацию и сохранение ECH-рецепта. Полевая активация холодного ECH-триггера и переносимость между кластерами вынесены в [VERIFY-ECH](#verify-ech). [Кодек](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/tcp_order.rs#L26) · [W1 №1](evidence.md#ev-w1-07) · [Проверка кодека](evidence.md#ev-w1-24) · [Измеренный ECH](evidence.md#ev-w1-27) · [W2 сверка](evidence.md#ev-w2-34)

<a id="tls-prefix"></a>

### TLS-PREFIX · Ранний разрез TLS-записи по префиксу

`ClientHelloRecordSplit::at_prefix` используется в тракте TLS record. Есть тесты PQ-приветствия и ECH с видимым SNI или без него. Подтверждение разбора и сквозной эффект конкретного плана учитываются отдельно. [Разбор](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-core/src/tls.rs#L241) · [Пакетный тракт](../../crates/r2o-datapath/src/tls_record_runtime.rs) · [W1 №4](evidence.md#ev-w1-10) · [PQ-профиль](evidence.md#ev-w1-25) · [W2 сверка](evidence.md#ev-w2-35)

<a id="disc-group"></a>

### DISC-GROUP · Ранний SYN, точные привязки и групповой опыт

Находки S1–S7 сверены отдельно. Порядок приоритета текущей привязки и применимость нового плана проверяются по контексту конкретного потока.

| Идентификатор | Состояние механизма |
| --- | --- |
| <a id="disc-group-fast"></a> **DISC-GROUP-FAST** (S1) | Быстрая семейная фаза пробует один кандидат с ограниченным сроком до обычного поиска. Первый исторический A/B не доказал ускорения первого запроса. [Проверка](evidence.md#ev-w2-12) · [Семейный запуск](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L12618) |
| <a id="disc-group-sibling"></a> **DISC-GROUP-SIBLING** (S2) | Sibling-кандидат предусмотрен уже на SYN. Подтверждение на самом целевом имени влияет на ранг. Номера слотов относятся к соответствующей сборке. [Исходная находка](evidence.md#ev-w2-04) · [SYN-кандидат](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L16651) |
| <a id="disc-group-ttl"></a> **DISC-GROUP-TTL** (S3) | Метаданные endpoint→target живут до 600 с независимо от ограниченного времени хранения payload. Это не доказывает память фильтра по TCP-кортежу. [Замер и тест](evidence.md#ev-w2-12) · [TTL](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L17747) |
| <a id="disc-group-exact"></a> **DISC-GROUP-EXACT** (S4) | Точная привязка известного имени приоритетна, но не закрывает перенос на другой хост с тем же адресом. `449fbf7` снял лишний прогон preflight для точной привязки. `8beec07` добавил раннюю установку плана, уже подтверждённого на целевом имени. [Лог A/B](evidence.md#ev-gt-05) · [Ранний выбор](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L10825) |
| <a id="disc-group-metrics"></a> **DISC-GROUP-METRICS** (S5) | В диагностике есть first-plan, пропущенные групповые и семейные пробы, fast-family и sibling. Время первого подтверждения и пользовательский ответ сравниваются раздельно. [Исходная находка](evidence.md#ev-w2-07) · [Итоговые счётчики](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L17374) |
| <a id="disc-group-prewarm"></a> **DISC-GROUP-PREWARM** (S6) | DNS-prewarm связывает A/AAAA с ранним SYN. В штатной конфигурации включён. В одной серии A/B после предварительного DNS новый путь дал 3/3 полных HTTP 404 на корне GGC в первом соединении. [Условия и времена](evidence.md#ev-w2-13) · [Настройка](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/router/config.default#L5) |
| <a id="disc-group-cluster"></a> **DISC-GROUP-CLUSTER** (S7) | В `a98a26a` функция `matching_domain_group` вычисляет основной и совместимый прежний ID. `GroupKey::cluster_fits` принимает нулевой, совпадающий или совместимый прежний ключ. Несовместимые ненулевые кластеры отсеиваются. См. [DISC-CLUSTER-REUSE](#disc-cluster-reuse). [Контракт и тесты](evidence.md#ev-w2-14) · [Выбор ключа](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/catalog.rs#L462) |

Собственные старые и новые каталоги и A→B сравнивались на стенде и в поле. Были как подтверждённые попадания, так и тайм-аут быстрого кандидата с последующим семейным восстановлением. Одна успешная группа не означает равный результат для остальных имён или провайдеров. [Обработчик раннего SYN](../../crates/r2o-datapath/src/early_tcp.rs) · [Ключ группы](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/catalog.rs#L369) · [Метрики](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L17371) · [S1–S5](evidence.md#ev-w2-12) · [S6](evidence.md#ev-w2-13) · [S7](evidence.md#ev-w2-14) · [Проверка 0040](evidence.md#ev-w2-16) · [A→B](evidence.md#ev-gt-03)

<a id="disc-group-proof"></a>

### DISC-GROUP-PROOF · Контекст и качество группового наблюдения (E2/E5)

В `GroupKey` есть `network_id` и профиль клиента с обратной совместимостью старых привязок. Текущий `client_profile` описывает TCP timestamps, возможность расширить его до JA4 оставлена на будущее. В наблюдениях учитываются источник, свежесть, стоимость и число проб. Ранжирование отдаёт предпочтение подтверждённому на целевом имени кандидату. E1/E3/E6 отражены в [DISC-GROUP](#disc-group). [Ключ и совместимость](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/catalog.rs#L369) · [Ранг наблюдения](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6607) · [Исторический MVP](evidence.md#ev-w2-46)

В `ee3786c` для установленного группового плана исправлена выборка TCP APPLIED с нулевым trial ID. Проверяются время, порт пробы, сервер, транспорт, профиль и идентификатор плана. Проверка нового назначения и требование протокольного ответа сохранены. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

<a id="disc-direct"></a>

### DISC-DIRECT · Видимость прямого доступа для формы потока

Байпас `SET_BYPASS` ставится из наблюдений каталога с привязкой к имени и форме. В поле ECH-форма отличалась от сохранённой TLS 1.3, из-за чего временные планы меняли рабочий прямой трафик. В той серии обработку восстановили наблюдения прямого доступа на новых формах. Наличие механизма и данные конкретного роутера имеют разную область применимости. [Установка байпаса](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L5114) · [Полевой разбор с HTTP и DNS исходами](evidence.md#ev-w1-32)

<a id="disc-panel"></a>

### DISC-PANEL · Диагностика результата Discovery

Панель показывает причины завершения и задержку. Для обычных завершённых карточек введён срок 15 с, для «обходить нечего» — 5 с, что подтверждается изменением `0971544` и проверками жизненного цикла карточек. Результаты прежних полевых наблюдений и времена отдельных ресурсов остаются в протоколах. [Проверки панели](../../crates/r2o-panel/tests/browser.cjs) · [Сроки карточек](https://github.com/t0fox/r2o/commit/0971544) · [Панель 7 декабря](evidence.md#ev-w1-31) · [Живые поиски](evidence.md#ev-w1-33)

В `ee3786c` журнал различает фактическое исполнение, результат протокольной проверки, ошибку процедуры, отказ исполнителя, тайм-аут подключения и причину отказа в допуске. При нехватке слота или заполнении очереди для TCP предусмотрена одна отложенная попытка с прежними ограничениями. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

<a id="plat-firewall"></a>

### PLAT-FIREWALL · Проверка правил, очередей и восстановление fw4

F1/F1a и F5 объединяют проверку порядка цепочек, живого peer NFQUEUE и восстановление после пересборки. Приостановка admission в OpenWrt/ImmortalWrt заменила прежний вариант ограниченного допуска новых потоков. Исторические результаты этих двух режимов относятся к разным ревизиям. Остановка возвращает штатный допуск. Конфигурация правил и прохождение LAN измеряются независимо. [nftables](../../crates/r2o-datapath/src/platform/nft.rs) · [iptables](../../crates/r2o-datapath/src/platform/iptables.rs) · [F1/F1a/F5](evidence.md#ev-pl-01) · [Обновление режима fw4](evidence.md#ev-pl-02)

В `dfed3b1` прозрачный Telegram использует общий выбор портов при запуске и восстановлении правил. По умолчанию остаются 443 и 5222. TCP 80 включается явно для obfuscated2 на известных адресах DC в пределах сетей Telegram. Проверены модели iptables и nftables, проверка Telegram Desktop на MIPS BE остаётся открытой. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

<a id="plat-account"></a>

### PLAT-ACCOUNT · Conntrack accounting

Проверка разделяет состояние sysctl и выборку счётчиков существующих записей. Прежняя сессия может продолжить обмен без счётчика, пока новая сессия попадает в очередь. Неизвестный procfs учитывается отдельно. [Выборка conntrack](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform.rs#L504) · [F2](evidence.md#ev-pl-01)

<a id="plat-dns-lease"></a>

### PLAT-DNS-LEASE · Восстановление DNS-привязок

Backend проверяет наличие lease и повторно применяет активные записи. Протокол фиксирует восстановление IPv4/IPv6, остаток TTL и fallback для старого ipset. Ограничения UID вынесены в [PLAT-DOH3](#plat-doh3). [Проверка lease](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/nft.rs#L92) · [F6](evidence.md#ev-pl-01) · [Регрессии](evidence.md#ev-pl-05)

<a id="plat-proof"></a>

### PLAT-PROOF · Раздельное доказательство локального и LAN-обмена

Реализованы отдельные признаки исполнения, TLS и клиентского ответа, включая сопоставление события с потоком и планом. В HTTP/3-сценарии 503 остаётся результатом приложения при подтверждённом исполнении. Это свойство диагностических полей совместимо с открытым вопросом политики статусов обычного HTTP в [TLS-HTTP-STATUS](#tls-http-status). [Поля диагностики](../README.md#диагностика) · [F8](evidence.md#ev-pl-01) · [Транзитная проверка](evidence.md#ev-pl-10)

<a id="plat-pmtu"></a>

### PLAT-PMTU · Сброс PMTU при сетевых изменениях

Обработчик маршрутов, линков, адресов и правил входит в платформенный тракт datapath. Платформенный аудит подтверждает сброс устаревшего PMTU по rtnetlink и повторное измерение после события. [Тракт маршрута и raw](../../crates/r2o-datapath/src/raw.rs) · [Обработка события маршрута](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/r2o_route.rs#L1777) · [F10](evidence.md#ev-pl-01)

<a id="plat-memory"></a>

### PLAT-MEMORY · Оценка памяти на ядрах без MemAvailable

На старых ядрах ограничитель замеров оценивает доступную память по свободной памяти и части освобождаемого кэша. Влияние CPU, conntrack и NFQUEUE на допуск замеров оценивается и при неполном сигнале памяти. Отчёт панели о деталях процессов имеет свой возраст. [Разбор meminfo](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/r2o_resource_limit.rs#L239) · [F11](evidence.md#ev-pl-01) · [Давление очередей и свежесть диагностики](evidence.md#ev-nf-02)

<a id="nfq-measure"></a>

### NFQ-MEASURE · Ответы контрольных измерений вне NFQUEUE

nftables сохраняет `MEASURE_MARK` в conntrack и исключает обе стороны контрольного соединения из очереди. iptables использует CONNMARK и connmark. DNS-очередь для принадлежащих своему тракту измерений сохранена. На ARM64 отдельно проверялись метка 47 и обычный пользовательский ответ через R2O. [Тест nftables](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/nft.rs#L587) · [Тест iptables](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/iptables.rs#L1520) · [Регрессия DNS-очереди](https://github.com/t0fox/r2o/commit/7d616ca) · [Разбор и замер](evidence.md#ev-nf-03)

<a id="nfq-http-window"></a>

### NFQ-HTTP-WINDOW · Граница позднего HTTP-ответа

Ответное HTTP-окно ограничено восемью дополнительными пакетами, с 9-го по 16-й при стандартном основном окне. Поздние запросы и детекция закрытия остаются видимыми. Замер скорости на ARM64 был внешним и зависел от сети, детерминированная проверка покрывает наличие границы в правилах. [Шаблон nft](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/firewall.nft#L90) · [Тест iptables](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/iptables.rs#L1552) · [Проверка до и после](evidence.md#ev-nf-05)

<a id="yt-avatar"></a>

### YT-AVATAR · Устаревший план имени блокирует ресурсы YouTube

13 декабря на релизе `r2o-20261213-1220-1a84ad6-49108805861` запросы Chromium/Edge к `yt3.ggpht.com` (аватарки каналов) зависали и завершались `ERR_CONNECTION_RESET` через 39–40 с, тогда как `curl` с Schannel получал тот же URL за 0,12–0,38 с. В каталоге для `yt3.ggpht.com` была сильная привязка `level 3` с планом `1f9913…` (форма ECH, профиль TS, endpoint `203.0.113.60`), полученным ранее для `www.youtube.com`. Chrome шёл на `203.0.113.58`, получал этот план, но ServerHello не приходил. Семейная проверка подтвердила другой план `0d669b…` для формы 13 живым ServerHello, однако `r2o_discovery_existing_binding_blocks_outcome` считал цель уже покрытой старой привязкой и не сохранял результат; старый план продолжал применяться.

Исправление: семейная проверка перед сохранением помечает конкурирующие привязки того же имени, семейства, транспорта, базовой формы и TCP-профиля на перепроверку; та же пометка повторяется на дисковом каталоге перед проверкой покрытия. При подтверждённом семейном плане номинальное покрытие другой формой больше не блокирует сохранение проверенного плана для наблюдаемой формы. Условие — именно подтверждённый семейный план после молчания под прежним планом; обычное одиночное молчание по-прежнему не снимает привязку.

Проверка на роутере: до исправления 5/5 запросов `yt3.ggpht.com` завершились ошибкой через 39–40 с, Edge headless не отдал DOM за 20–30 с. После ручной замены привязки в каталоге браузерный `fetch` — 126 и 91 мс (200 OK, 4159 и 2091 байт), Edge headless — 4 с и 551 байт DOM, главная страница YouTube — 4 аватарки по h2 за 120–128 мс. После развёртывания исправленного контроллера старая привязка получила `recheck_since=2026-12-13T14:57:12Z`, точный `fetch` занял 49 мс, Edge headless — 3,7 с, главная страница — 2 аватарки за 0 и 154 мс. Видеотракт YouTube (4K, первый кадр около 0,5 с, рост буфера с 7,8 до 15,0 с за 4 с) не деградировал. [Замеры](evidence.md#ev-yt-avatar) · [Пометка привязок](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6331) · [Коммит 587e771](https://github.com/t0fox/r2o/commit/587e771)

Отдельная серия замеров видеотракта устойчивого дефицита не нашла: популярное 4K, редкое 1080p, live 1080p и TCP-only к локальному GGC укладываются в запас по полосе; чистый TCP-only Edge (`--disable-quic`) включал 4K за 251–718 мс и набирал буфер 34,4 с, а разовый TTFB 19 с у редкого ролика не воспроизвёлся. [Видеотракт](evidence.md#ev-yt-video-parity)

**Полевой тест 16 декабря: новые узлы Google Video.** Диагностика `r2o-diagnostics (13).json` (и ранее `(12)`) показала, что новый узел `r5---sn-5go7yner.googlevideo.com` (и узлы `r5---sn-u14g55-c3.googlevideo.com`, `r2---sn-4g5ednks.googlevideo.com`) зависал на первом TLS-соединении: Discovery завершался `inconclusive`/`failed` после 206,7–212,8 с, 73–77 проб с причиной «исчерпан общий бюджет проб Discovery», а в каталоге не было кластерного соседа для переноса плана. Теперь первый SYN для Google-адреса берёт подтверждённый план видеосервера из той же подсети /24 до ClientHello, sibling-поиск учитывает CDN-кластер `sn-...` между зонами `googlevideo.com` и `c.youtube.com` и принимает один успешный обмен такого соседа, а повтор ClientHello под неподходящим планом сначала запускает семейную проверку вместо полной классификации. В полевом прогоне на OpenWrt после развёртывания новый валидный узел `rr3---sn-5go7yner.googlevideo.com` получил `video_neighbor=true`, план `70aeae532e2aad5e45ed96dc6e4613e5`, ServerHello и ответ HTTP 404 за 140 мс (TCP 46 мс, TLS 107 мс); `rr2---sn-5go7yner.c.youtube.com` — за 156 мс. Три чистых контекста YouTube 4K (`hd2160`) дали первый кадр за 252–255 мс после запуска воспроизведения, буфер 4,3–4,9 с сразу и 12,8–13,2 с через 2,1 с, без `stalled` и без повторных остановок. Синтетические имена `rr5---sn-5go7yner.*` не подтвердились как отвечающие TLS-сервером и в зачёт не приняты. [CLS-41](evidence.md#ev-yt-video-neighbor-41)

**Полевой тест 16 декабря: видеосервер Google в российской подсети.** При открытии видео YouTube браузер обращался к `rr5---sn-ug5onuxaxjvh-n8v6.googlevideo.com` (`188.43.61.144`, подсеть `188.43.0.0/16` из `ru-cidr`), но соединение зависало на TLS, хотя каталог и Discovery были активны. Строгий режим «не трогать российские сети» исключал такие адреса из SYN-проб и Discovery, а семейная проба, уже успевшая подтвердить план `70aeae…` за 56 мс, не могла сохранить привязку из-за проверки исключения. Теперь узлы CDN-кластеров `rN---sn-...`/`rrN---sn-...` не считаются российскими целями по одному IP: к ним применяются подтверждённые планы, разрешены пробы и сохранение привязки, а явные пользовательские исключения по IP/подсети/имени сохранены. После развёртывания новый неиндексированный узел `rr1---sn-ug5onuxaxjvh-n8v6.googlevideo.com` (`188.43.61.140`) на первом же SYN получил `video_neighbor=true` и план `70aeae…`, ServerHello и HTTP 404 за 67 мс (TCP 18 мс, TLS 56 мс); ранее зависавший `rr5---sn-ug5onuxaxjvh-n8v6.googlevideo.com` — за 69 мс. [CLS-42](evidence.md#ev-yt-video-ru-cdn-42)

Отдельный отчёт по MIPS BE на `1a84ad6` касается рывков видео. В `587e771` заменяется привязка после успешной проверки. Работа с доказательством исполнения и допуском в `ee3786c` проверена на ПК. Связанный с рывком эпизод на роутере пока не воспроизведён. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

<a id="status-verify"></a>

## Требует проверки

<a id="verify-matrix"></a>

### VERIFY-MATRIX · Холодная матрица и самостоятельный контроль приложения

Сохранены холодные, повторные, накопленные и Playwright-прогоны разных сборок. В историческом срезе 7 декабря семь сценариев получили 3/3, Discord проверялся по UI. Для текущего релиза очистить каталог один раз, выполнить полную матрицу три раза и считать принятым ресурс с минимум двумя полными успехами. Для YouTube нужен playback, для Discord — вход, обновление, двусторонний голос и stream, для Telegram — отдельно MTProto и медиа. Раздельно фиксируются CAPTCHA, авторизация, DNS-политика, внешний HTTP-отказ и неполное тело. [Матрица 7 декабря](evidence.md#ev-cm-00) · [Ограничения](evidence.md#ev-cm-01) · [Матрица 0040](evidence.md#ev-w2-16) · [Критерии приёмки](evidence.md#ev-w1-21)

<a id="verify-ech"></a>

### VERIFY-ECH · Холодное создание и перенос рецепта в поле

На временных планах A/B часть проб не дала факта применения. В обновлённом полевом окружении сохранённый семейный план уже покрывал часть ECH-целей и холодная генерация не запускалась. Для закрытия требуются чистая клиентская сессия, контролируемый исходный каталог, реальный триггер холодного рецепта, `APPLIED`, полезный ответ клиента и повтор на новой совместимой цели. [Page-level A/B](evidence.md#ev-w1-26) · [Полевые проверки 8 декабря](evidence.md#ev-w1-37)

<a id="verify-video-source"></a>

### VERIFY-VIDEO-SOURCE · Ограничение самого видеосервера

Отдельного `SourceLimited` в итогах Discovery нет. Источник с быстрыми TCP ACK и медленной выдачей требует отделения от обрыва доступа. В исторических источниках фигурируют 2,9 с до данных и порции 0,5–1,6 Мбит/с. Приёмка сравнивает контрольный узел, характер отдачи и проигрывание, отдельно для TCP и QUIC. [Исходы Discovery](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/discovery/outcomes.rs#L42) · [W1 №2](evidence.md#ev-w1-08) · [Открытые вопросы](evidence.md#ev-w1-34)

<a id="verify-tcp-tuple"></a>

### VERIFY-TCP-TUPLE · Память сетевого пути на TCP-кортеже

Повторное использование UDP-порта для QUIC уже измеряется отдельно. 600-секундный кэш endpoint→target помогает запоминать цель и не является измерением памяти конкретного TCP-кортежа. Нужно воспроизвести старый и свежий исходные порты при неизменных цели и профиле. Указанные в Wiki ~10 минут остаются гипотезой для этого провайдера и стенда. [Реестр QUIC](../../crates/r2o-controller/src/r2o_quic_http3.rs) · [W1 №6](evidence.md#ev-w1-12) · [S3](evidence.md#ev-w2-05)

<a id="verify-sni-case"></a>

### VERIFY-SNI-CASE · Контроль имени в другом регистре

Действующая схема сравнивает целевое имя и контрольное приветствие. Отдельная проба с другим регистром SNI не подтверждена просмотренными ветками. До изменения нужна проверка, что целевой сервер допускает выбранный регистр и что контроль помогает разделить зависимость от имени и адреса. [Контроль ClientHello](../../crates/r2o-controller/src/response.rs) · [W1 №8](evidence.md#ev-w1-14)

<a id="verify-probe-rate"></a>

### VERIFY-PROBE-RATE · Гипотеза о заморозке из-за темпа TLS-проб

Есть общие бюджеты, повторные попытки, задержки планировщика и ограничения очереди. Ветвей, подтверждающих предложенный в W2 лимит нового TLS-сеанса на пару имя/IP и переход именно в описанное состояние 120/600 с, не найдено. Аудит W2 опирался на код и Wiki. Нужен повтор на контролируемом стенде с фиксированным профилем, затем проверка влияния на холодную матрицу. [Raw-пробы](../../crates/r2o-controller/src/raw_probe.rs) · [W2 №3](evidence.md#ev-w2-24) · [Границы экспериментов](evidence.md#ev-w2-50)

<a id="verify-address-quarantine"></a>

### VERIFY-ADDRESS-QUARANTINE · Повторные адресные отказы в одном диапазоне

`R2oDeadAddressCache` учитывает адресные отказы. Предложение P1-3 объединять подтверждённые отказы для подсети или группы обратного DNS остаётся отдельной гипотезой. Приёмка требует минимум нескольких независимых адресов, проверки каждого нового endpoint и заведомо доступного контрольного адреса. Правило отклонения обобщения по одному отказу приведено в [REJECT-UNVERIFIED](#reject-unverified). [Кэш адресных отказов](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L19752) · [Приоритет P1-3](evidence.md#ev-w2-42)

<a id="plat-ppe"></a>

### PLAT-PPE · Видимость аппаратно ускоренного потока (F3)

Правила PPE и диагностика присутствуют. Полевой критерий требует совместить LAN/WAN-трассы, счётчики PPE и NFQUEUE, ClientHello/QUIC Initial и полный результат клиента. Нужны новые и ранее ускоренные потоки, TCP/UDP, IPv4/IPv6, Ethernet/Wi‑Fi и IPoE/PPPoE при наличии. Статус правил показывает конфигурацию. Практическую видимость подтверждает сопоставленный поток. [Тракт PPE](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/iptables.rs#L637) · [Сценарий F3](evidence.md#ev-kp-01) · [Полевые ограничения](evidence.md#ev-pl-09)

<a id="plat-fastnat"></a>

### PLAT-FASTNAT · Возврат FastNAT и поведение NDM (F4)

Код сохраняет исходное значение, применяет 0, проверяет read-back и оставляет журнал при конфликте или ошибке. Проверки на модели sysctl отделены от взаимодействия с оригинальным NDM, PPE и реальным WAN/PPPoE. Сравнить начальное состояние, старт, переподключение, остановку и повтор после ошибки в рамках одной загрузки. [Журнал FastNAT](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/keenetic.rs#L16) · [Сценарий F4](evidence.md#ev-kp-02) · [Границы QEMU](evidence.md#ev-kp-03)

<a id="verify-nfq"></a>

### VERIFY-NFQ · Сравнение ресурсоёмкости, PORTS и памяти

В MIPSEL-снимке наблюдались занятое ядро, срабатывание ограничителя NFQUEUE, 100–150 с ожидания в очереди и устаревший отчёт. В ARM64 измерялись последствия изменения mark и позднего HTTP-окна. Для сравнения работы на текущем выпуске нужны одинаковые порты, окно, нагрузка, ревизия, состояние каталога и ускорения. Раздельно приводить CPU, возраст пакета, потери, `RssAnon`/PSS и размер ELF. Суммарный RSS учитывает общие страницы несколько раз. Локальное сужение `PORTS` — проверяемый профиль, а не новый дефолт. [Счётчики](evidence.md#ev-nf-02) · [Замеры памяти](evidence.md#ev-nf-06) · [Порядок A/B](evidence.md#ev-nf-07) · [Платформенные замеры](evidence.md#ev-pl-10)

<a id="status-rejected"></a>

## Отклонено

<a id="reject-wssize"></a>

### REJECT-WSSIZE · Изменение объявленного TCP-окна

`wssize` и его производные исключены правилами проекта. Историческая оценка фиксирует стоимость наблюдения всех ACK, ограничение скорости длительной передачи и отсутствие SNI на первом SYN. Диагностику малых окон ведёт [TLS-SHORT-HELLO](#tls-short-hello). [Аргументы и оценки](evidence.md#ev-w1-06) · [Правила проекта](../../AGENTS.md#база-знаний-zapret-wiki)

<a id="reject-budget"></a>

### REJECT-BUDGET · Универсальный потолок 60 с и 24 пробы

Правка `e6304ad` отменена в `05c8b96`. Открытая задача — подтвердить выигрыш раннего пути и ограничителей на одинаковом каталоге и измеренной нагрузке. [Отмена](https://github.com/t0fox/r2o/commit/05c8b96) · [Риски сравнения выпусков](evidence.md#ev-w2-37) · [Ограничения реализации](evidence.md#ev-w2-48)

<a id="reject-unverified"></a>

### REJECT-UNVERIFIED · Обобщение без совместимой области и повторной проверки

Отброшены хардкод GGC-имён, пропуск подсети по одному отказу, признание группы по одному неподтверждённому успеху и установка только по IP без сверки контекста. Удалённое похожее имя и похожий TLS-профиль рассматриваются как подсказки для выбора проверки, итог новой цели учитывается отдельно. Уточнение 10 декабря: для точной привязки это правило пока не выполнено — одиночный probe-успех сразу пишет `level: 3`, см. [DISC-SINGLE-PROOF](#disc-single-proof). [Ограничения раннего выбора](evidence.md#ev-w2-19) · [Границы группового опыта](evidence.md#ev-w2-48)
