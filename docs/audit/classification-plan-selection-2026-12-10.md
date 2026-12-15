# Углублённый аудит классификации и выбора планов R2O

Дата: 10 декабря 2026 года.

Ревизия: `origin/main` `f4d8181a843f30cd9adb89f3fb1da5c5990c7df8`.
Коммит `f4d8181` меняет только `AGENTS.md`, `docs/README.md`,
`docs/audit/findings.md`, `docs/audit/evidence.md` и
`tools/progress_audit.py`; код контроллера и datapath соответствует
`fbfb7bd`. Это проверено `git show --stat f4d8181` (в выводе нет файлов
`crates/r2o-controller/src` и `crates/r2o-datapath/src`).

Режим работы: только чтение. Код не изменялся. Отчёт дополняет
[реестр находок](findings.md) и [протоколы](evidence.md); новые
идентификаторы и ссылки на доказательства добавлены туда же.

## Как читать отчёт после изменений 11–15 декабря

Это датированный отчёт. Описания ошибок, оценки стоимости и номера строк в разделах 1–12 относятся к указанным выше исходникам. План улучшений отражает предложения того дня. Для текущей диагностики используйте [реестр](findings.md#сводка-сверки-15-декабря) и [техническое руководство](../README.md#discovery-и-каталог).

| Какой вывод из исходной ревизии изменился | Что проверять в `a98a26a` |
| --- | --- |
| Читаемый сокет смешивался с ACK | [Четыре исхода пробы](findings.md#tls-ack). Закрытие, ответ и подтверждение передачи различаются. |
| Общий перебор мог запускаться после терминального исхода | [Предикат по вердикту](findings.md#disc-verdict-fallback) и допуск [вопросов о свойствах](findings.md#disc-props-gate). Число 49 из раздела 11 не является обязательным числом проб на каждую задачу. |
| Кластер терялся при выборе группы | [Сопоставление основного и прежнего ключа](findings.md#disc-cluster-reuse). Учитывайте формат исходного каталога. |
| Первый успех сразу давал сильную запись | [Принадлежность подтверждения](findings.md#disc-single-proof) определяет начальный уровень. Повторное применение предварительного плана само по себе не повышает уровень. |
| Быстрый ответ измерителя считался достаточным для сервиса | [HTTP-статусы](findings.md#tls-http-status), [первый пакет голоса](evidence.md#ev-discord-voice-39) и [реальный стрим](evidence.md#ev-discord-stream-38) имеют разные критерии. |

Для повторения опыта фиксируйте SHA, DNS-путь, адрес и семейство, версию клиента и состояние каталога. Применяйте один и тот же критерий к обеим сборкам. Сравнение первого ответа сервера в одном прогоне с загрузкой страницы в другом не измеряет ускорение.

## 1. Что проверено

Изучены статьи Zapret Wiki (Markdown-исходники с
<https://vzvbllsxjz.zapret.moe/>):

- [Zapret/Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md) —
  таблица видов блокировки, контроль `example.com`, имя в другом регистре,
  проверка нескольких адресов, три успешных открытия и объём для «надёжной»
  стратегии.
- [Zapret2/verify-strategy](https://vzvbllsxjz.zapret.moe/Zapret2/verify-strategy.md)
  — разница между `curl`/автоподбором и реальным приложением, новое
  соединение, полный обмен, ложные «работает» и «не работает».
- [DPI/tspu-inspectors-checkers-2026](https://vzvbllsxjz.zapret.moe/DPI/tspu-inspectors-checkers-2026.md)
  — послойные ярлыки `SYN DROP`, `TCP RST`, `TLS RST`, `TLS DROP`,
  `TLS ALERT`, `TLS SPOOF`, `TLS MITM`, `TCP16-20`, `ISP PAGE`; контрольная
  группа и отказ от вывода, когда контроль сам сломан.
- [DPI/dpi-analysis-pipeline](https://vzvbllsxjz.zapret.moe/DPI/dpi-analysis-pipeline.md)
  — воронка «TCP/IP → маркер → JA3/JA4 → сертификат → метаанализ → ML»,
  RST/drop/throttle.
- [DPI/tspu-tls-ip-filter-tcp-window-october-2026](https://vzvbllsxjz.zapret.moe/DPI/tspu-tls-ip-filter-tcp-window-october-2026.md)
  — фильтр по адресу, читающий ответ сервера в пределах TCP-окна; случай
  `googlevideo` и NextDNS; запрет слепого `wssize`.
- [DPI/nextdns-doh-sni-block-october-2026](https://vzvbllsxjz.zapret.moe/DPI/nextdns-doh-sni-block-october-2026.md)
  — блок по имени во втором пакете ClientHello, малый серверный window,
  почему автоподбор видит «рабочие» стратегии, а браузер — сбросы.
- [DPI/gemini-tls-drop-claim-check-october-2026](https://vzvbllsxjz.zapret.moe/DPI/gemini-tls-drop-claim-check-october-2026.md)
  — сервис может быть закрыт сам для России; TLS и HTTP при этом отвечают,
  но приложение недоступно.
- [DPI/tspu-false-blocks-june-2026](https://vzvbllsxjz.zapret.moe/DPI/tspu-false-blocks-june-2026.md)
  — И-триггер «подсеть + JA4 + частота», ложные блокировки легитимных
  сайтов, «через раз».
- [DPI/subnet-whitelist-blocking-2026](https://vzvbllsxjz.zapret.moe/DPI/subnet-whitelist-blocking-2026.md)
  — блок подсети/облака, а не домена; разные адреса одной зоны ведут себя
  по-разному.
- [DPI/tspu-disable-quic-chrome](https://vzvbllsxjz.zapret.moe/DPI/tspu-disable-quic-chrome.md)
  — UDP/QUIC ломается иначе, чем TCP; отключение QUIC — клиентская мера,
  а не доказательство блокировки.
- [DPI/ttk-youtube-ggc-october-2026](https://vzvbllsxjz.zapret.moe/DPI/ttk-youtube-ggc-october-2026.md)
  и [DPI/ggc-googlevideo-how-it-works](https://vzvbllsxjz.zapret.moe/DPI/ggc-googlevideo-how-it-works.md)
  — один узел GGC может быть медленным/закрытым, соседний — работать;
  имя и адрес нужно проверять раздельно.
- [DPI/google-dns-8888-block-july-2026](https://vzvbllsxjz.zapret.moe/DPI/google-dns-8888-block-july-2026.md)
  и [DPI/tspu-dns-nsdi-dnat-august-2026](https://vzvbllsxjz.zapret.moe/DPI/tspu-dns-nsdi-dnat-august-2026.md)
  — DNS-политика, перехват и подмена ответов.

Код прослежен по цепочке:

`DNS/flow event → DiscoveryTarget → classify.rs (Verdict) → ResultKind/Evidence
→ known plans/group/sibling → generic fallback/props/volume → datapath APPLIED
→ fetch (HTTP/TLS) → Outcomes/Catalog (learning)`.

Основные точки: `crates/r2o-controller/src/classify.rs`,
`discovery.rs`, `discovery/outcomes.rs`, `discovery/outcomes/client.rs`,
`catalog.rs`, `groups.rs`, `fetch.rs`, `response.rs`, `main.rs`,
`crates/r2o-datapath/src/early_tcp.rs`.

Ограничение проверки: на Windows `cargo test` не собирается из-за
отсутствующего `dlltool.exe` (`getrandom`/`windows-sys`). Это уже
зафиксировано в исторических протоколах. Поэтому ниже отдельно указано,
что подтверждено кодом, что — существующим unit-тестом, а что требует
Linux netns/QEMU. Полевая матрица выполнена после первичной сверки,
её результаты — в разделе 12.1 и [CLS-18](evidence.md#ev-cls-18).

## 2. Главный вывод

Классификатор TCP/TLS в R2O сильнее, чем обычно ожидается: он различает
`Clear`, `Prefix`, `WholePacket`, `Opaque`, `Address`, `Response`,
`Flaky`, `Unreachable`, `NoQuic`, использует контроль другим именем,
повторы, нейтральный ACK и ACK настоящего ClientHello, а история
приложения отделена от транспорта. Это подтверждается кодом
`classify.rs:1471-1545` и деревом `classify.rs:2161-2799`.

Главная проблема находится **после** классификации, на стыке
«классифицированное состояние → направление поиска»:

1. **Вердикт не является воротами для запасного перебора.** Ветка
   `main.rs:23645-23674` создаёт `FallbackQueue` при
   `outcome.plan_text.is_none()` и не проверяет `Address`, `Response`
   или `Unreachable`. Поэтому после вывода «содержимым не обойти»
   R2O всё равно может перебрать до 49 плеч (общий cap 67 проб).
   Это самый дорогой и самый бессмысленный участок.
2. **HTTP-статус не входит в доказательство доступа.** Полный
   `403/404/429/5xx` считается `Application` (`fetch.rs:2797-2803`,
   `main.rs:11476-11495`, тест `fetch.rs:7180-7186`). На пути
   «прямой доступ» такой ответ, наоборот, не считается
   `direct_complete` и назначает повтор с интервалом 15 секунд
   (`main.rs:5909-5927`). Один и тот же статус даёт два
   противоположных ошибочных поведения.
3. **Область опыта шире, чем записано в каталоге.** `cluster_id`
   учитывается при голосовании группы, но не передаётся в ключ
   сопоставления при повторном использовании
   (`main.rs:6134-6155`); `GroupKey::fits` трактует 0 как wildcard
   (`catalog.rs:402-432`). План, подтверждённый в одном CDN-кластере,
   может быть выбран для другого.
4. **Один прикладной ответ создаёт сильную привязку.** Новый
   `Binding` сразу получает `level: 3` (`discovery.rs:1925-1941`),
   а цикл подтверждения выходит по первому `Verified`
   (`main.rs:13680-13685`). Для «через раз» и для ложного 403 это
   слишком высокая уверенность.

Отдельный ответ на вопрос «стоит ли отказываться от fallback 49» —
в [разделе 11](#cls-fallback49): не удалять полностью, но перестать
запускать его безусловно и разделить на fast 8 + deep 8–12.

## 3. Конвейер: что именно доказывает каждый этап

| Этап | Код | Что доказывает | Что не доказывает |
|---|---|---|---|
| DNS/flow | `DiscoveryTarget`, `dns_health.rs` | имя, семейство, endpoint, доступность resolver | что resolver вернул честный адрес; что 127.0.0.1 — политика, а не сбой |
| TCP | `classify.rs:2219-2278` | есть/нет TCP, повторяемость, таймаут | что причина на стороне цели, а не локальный маршрут |
| Контроль именем | `classify.rs:2428-2488` | путь до того же IP жив для другого имени | что контрольное имя само не блокируется; что одного прохода достаточно |
| Нейтральный ACK | `classify.rs:2489-2546` | данные к адресу принимаются/режутся | что сервер приложения жив и отвечает по TLS |
| ACK ClientHello | `classify.rs:2547-2591`, `response.rs:1135-1223` | сервер подтвердил данные ClientHello | что это TLS-ответ, а не RST/FIN/алерт (`POLLIN` трактуется как ACK) |
| Разрез/префикс | `classify.rs:2688-2799` | сигнатура ломается разрезом; размер префикса | что план выдержит объём и приложение |
| `ResultKind` | `discovery/outcomes.rs:42-54` | `Application`, `Handshake`, `TransportAck`, `ProtocolResponse`, `TransportRejected`, `Rejected`, `Unknown`, `LocalError`, `Cancelled` | что `Application` означает успешный доступ, а не просто полный HTTP-ответ |
| Известные планы | `discovery.rs:706-758`, `main.rs:23378` | совместимость по отпечатку коробки | что отпечаток однозначен и что план переносим на другой кластер |
| Групповой опыт | `main.rs:6308-6437` | подтверждение на членах группы | что `cluster_id`/сетевой контекст совпадают при выборе |
| Запасной перебор | `main.rs:23645-23674` | попытка найти план при отсутствии выразимого | что вердикт разрешает перебор; что это не `Address`/`Response` |
| Property-вопросы | `raw_probe.rs:855-974`, `main.rs:23216-23250` | свойства коробки | что они вообще будут заданы (гейт `!search_owned`) |
| `APPLIED` | datapath | точное исполнение плана | что клиент получил ответ |
| `fetch` | `fetch.rs:2797-3036` | TLS + HTTP-обмен | что доступ разрешён; что статус ожидаемый; что тело полное по смыслу |
| Обучение | `catalog.rs`, `discovery/outcomes.rs`, `groups.rs` | привязка/группа/ранг | что один успех достаточен; что отрицательный опыт не временный |

## 4. Матрица «признак — причина — достоверность — что проверить»

Обозначения достоверности: **A** — есть независимый контроль и повтор;
**B** — один подтверждённый признак без независимого контроля;
**C** — вывод из отсутствия/таймаута, причин несколько.

| Уровень и признак | Возможные причины | Что сейчас заключает R2O | Достоверность | Обязательная дополнительная проверка | Код | Wiki |
|---|---|---|---|---|---|---|
| DNS: `NXDOMAIN`, пустой ответ | политика DNS, сбой resolver, ошибка имени | цель может не появиться; `dns_health` даёт `NegativeAnswer` | C | сравнить системный resolver и доверенный upstream; отличить политику от сбоя | `dns_health.rs:204-255` | Blockcheck «DNS»; DNS NSDI |
| DNS: A/AAAA = `127.0.0.1`/`0.0.0.0` | DNS-политика, заглушка, hosts | `classify` ставит причину «localhost» и оставляет `Flaky` (default) | C | отдельный `DnsPolicy`/`LocalAddress`, без повторных проб | `classify.rs:2192-2201` | AGENTS; Blockcheck DNS |
| DNS: разные ответы у resolver'ов | подмена, CDN, geo-DNS | не классифицируется | C | эталонный ответ через доверенный DoH/DoT и сравнение | `dns_inventory.rs` (конфиг, не ответы) | Blockcheck «DNS подмена»; Google DNS |
| IP: SYN timeout | IP/подсеть, маршрут, сервер выключен, локальная сеть | `Unreachable`, повтор 15 с | C | контрольный endpoint, другой A/AAAA, другая семья, ICMP/route | `classify.rs:2246-2266`; `main.rs:28694-28713` | inspectors `SYN DROP`; Blockcheck IP |
| IP: TCP OK, данные нейтрального имени не ACK | адресный фильтр данных | `Address`, dead cache 10/30/60 мин | A | другой адрес/семья; не запускать content fallback | `classify.rs:2489-2546`; `main.rs:30269` | Blockcheck «бан по адресу» |
| IP: TCP OK, ClientHello ACK, TLS-ответа нет ни для цели, ни для контроля | фильтр ответа по адресу, мёртвый TLS-сервер | `Response`; known plans запрещены, но fallback не запрещён; повтор 45 с | B | второй адрес/семья, полный TLS с контрольным именем, решение «сервер или фильтр» | `classify.rs:2552-2591`; `main.rs:30269`, `23645` | Blockcheck «TLS по адресу»; TLS-IP filter |
| TCP: RST сразу после ClientHello | инъекция RST по SNI/IP, занятой сервер | `Prefix`/`Opaque`/`Address` в зависимости от контроля | B | `SO_ERROR`, `MSG_PEEK`, сравнить RST до/после имени | `response.rs:1001-1041` | inspectors `TLS RST` |
| TCP: молчание после ClientHello | drop по SNI, перегрузка, фильтр ответа | `Prefix`/`WholePacket`/`Response` | B | контроль другим именем, ACK настоящего hello, повтор с паузой | `classify.rs:2428-2591` | Blockcheck SNI; inspectors `TLS DROP` |
| TCP: обрыв после 16–20 КБ | l4-25/25 пакетов, throttling, медленный сервер | volume cut, план; иначе `Clear`→повтор | A/B | полный обмен, диапазон, контрольный узел, скорость | `main.rs:29096-29137`; `r2o_volume` | Blockcheck 16 КБ; inspectors l4-25 |
| TLS: разрез `pos=1` помогает, дальний — нет | префиксный матчер | `Prefix`, план по границе | A | повторить на новом соединении, проверить объём | `classify.rs:2688-2799` | Blockcheck; multisplit |
| TLS: любой разрез проходит | матчер требует пакет целиком | `WholePacket` | A | тот же план на новом соединении + объём | `classify.rs:2710-2737` | multisplit/whole |
| TLS: разрез не помогает, контроль проходит | содержимое важно, но гипотезы не хватило | `Opaque`; known plans + fallback | B | property-вопросы, ограниченный перебор, контроль результата | `classify.rs:2662-2676` | dpi-analysis-pipeline |
| TLS: фатальный alert | `unrecognized_name`, `handshake_failure`, MITM | `Trial::Failed` без типа алерта | C | разобрать AlertDescription; сертификат/ALPN | `response.rs:1553-1602` | inspectors `TLS ALERT`/`MITM` |
| TLS: сертификат не совпал | MITM, captive portal, чужой сервер | `fetch` отвергает; classifier может дать `Clear` по сырому ServerHello | B | проверять сертификат и ALPN до `Clear`/`direct_clear` | `fetch.rs:2342-2361`; `main.rs:23206-23209` | Blockcheck «чужой сертификат» |
| TLS: ECH принят/отвергнут | скрытый SNI, другой backend | `ech_accepted`, `peer_name_ok`; replay | B | сравнить public_name/origin, повторить с witness | `fetch.rs:2342-2361`; `main.rs:12632` | ECH-раздел Wiki |
| HTTP: 2xx полный | доступ есть | `Application` | A | ожидаемый путь/тело, реальный клиент | `fetch.rs:2797-2803` | verify-strategy |
| HTTP: 3xx внешний | редирект, портал, login | `Application`, цель перехода не проверена | B | перейти по Location или считать `ProtocolResponse` | `fetch.rs:506-518` | Blockcheck redirects |
| HTTP: 401/403 полный | WAF, geo, auth, RKN-заглушка | `Application` (если нет известных маркеров) | B | статус-класс, тело, контрольный запрос, foreign vantage | `fetch.rs:2797-2803`; `main.rs:11476-11495` | Gemini; Blockcheck |
| HTTP: 404 полный | ожидаемый gateway/путь, заглушка | `Application` на candidate path; `direct_complete=false` на direct path | B | ожидаемый статус для пути; не повторять 15 с | `fetch.rs:860-868`, `5826-5829` | Blockcheck |
| HTTP: 429/503 | rate limit, перегрузка, WAF | `Application`; direct path — повтор | B | `ProtocolResponse`/`Challenge`; пауза, не обучение | `fetch.rs:2797-2803` | inspectors 429; Blockcheck |
| HTTP: Cloudflare challenge | антибот | `Challenge`, не `Application` | A | не обучать; пауза 60 мин | `fetch.rs:451-457` | Blockcheck challenge |
| HTTP: заглушка провайдера 200 | подмена DNS/портал | может стать `Application` | C | маркеры, сравнение с контролем, DoH | `fetch.rs:5176-5228` | inspectors `ISP PAGE` |
| QUIC: Initial молчит, VN отвечает | блок Initial, не отсутствие QUIC | `NoQuic` («хост не обслуживает HTTP/3») | B | отдельный `QuicInitialBlocked`; один QUIC-план/пауза | `main.rs:39851-39899` | tspu-disable-quic |
| QUIC: handshake OK, data cut | throttling/фильтр data | `Cut`, план или `TransportRejected` | A | полный HTTP/3, повтор | `quic_replay.rs:661-682` | QUIC-раздел Wiki |
| Приложение: полный HTTP, но видео не играет | медленный GGC, CDN, приложение | `Application` | B | отдельный media/playback исход | `outcomes.rs:42-54`; `VERIFY-VIDEO-SOURCE` | TTK/GGC |

## 5. Находки

Ранжирование: сначала влияние на работоспособность и точность, затем
стоимость проверок, затем CPU/RAM. Трудоёмкость: S — до одного дня,
M — несколько дней, L — неделя и больше.

| # | ID | Находка | Значимость | Риск | Трудоёмкость | Статус |
|---|---|---|---|---|---|---|
| 1 | `DISC-VERDICT-FALLBACK` | `Address`/`Response`/`Unreachable` не запрещают generic fallback | критическая | до 49–67 проб на заведомо бесполезную цель | S | новая, открыта |
| 2 | `TLS-HTTP-STATUS` | 4xx/5xx считается `Application`; 403 на direct path даёт 15-секундный цикл | высокая | фантомные привязки, повторные поиски | S/M | подтверждена, открыта |
| 3 | `DISC-CLUSTER-REUSE` | `cluster_id` не участвует в выборе группы при повторном использовании | высокая | перенос плана между CDN-кластерами | S | новая, открыта |
| 4 | `DISC-SINGLE-PROOF` | один `Application` создаёт `level: 3`; цикл выходит по первому `Verified` | высокая | ложная уверенность на «через раз» | S/M | новая, открыта |
| 5 | `DISC-PROPS-GATE` | на Linux `Opaque` не задаёт property-вопросы из-за `!search_owned` | средняя/высокая | 49 плеч вместо 5 вопросов + 1 план | S | новая, открыта |
| 6 | `TLS-ADDRESS-RESPONSE` | `Response` не становится адресным отказом; 45 с и повтор | высокая | повторные пробы к мёртвому TLS | S | подтверждена, открыта |
| 7 | `DISC-TRANSPORT-LOCAL` | локальные ошибки маршрута/сокета становятся `Unreachable` | средняя | неверный диагноз «цель недоступна» | S | новая, открыта |
| 8 | `DISC-DNS-POLICY` | `127.0.0.1`/`0.0.0.0` дают `Flaky`, а не DNS-политику | средняя | повторные пробы, нарушение AGENTS | S | новая, открыта |
| 9 | `DISC-ADDRESS-CLEAR` | адресный `Clear` возвращается до HTTP/объёма | средняя | ложный direct-clear/MITM | M | новая, открыта |
| 10 | `DISC-CONTROL-SINGLE` | одно контрольное имя `disk.rzd.ru`, достаточно одного прохода | средняя/низкая | ложный `Address`/`Inconclusive` | S/M | новая, открыта |
| 11 | `DISC-QUIC-INITIAL` | VN отвечает, Initial молчит → `NoQuic`; QUIC-план не предлагается | низкая/средняя | QUIC остаётся сломанным | M | новая, открыта |
| 12 | `DISC-NEGATIVE-PROOF` | «нет ответа сервера» → `Rejected`: гипотеза проверена и отклонена | — | подавления истории нет | S | проверена, отклонена |
| 13 | `TLS-CLEAR-CONFIRM` | `confirm_clear` есть, но в production выключен | низкая/средняя | ложный `Clear` на «через раз» | S | новая, открыта |
| 14 | `DISC-BINDING-ADDRESS` | name-привязка не хранит IP/кластер | средняя | план с одного узла на другой | M | новая, открыта |
| 15 | `TLS-ACK` | `POLLIN` трактуется как ACK ClientHello | средняя | ложный `Response` | S | подтверждена, открыта |

### 5.1. `DISC-VERDICT-FALLBACK` — вердикт не закрывает запасной перебор

**Что видно.** После классификатора `outcome.plan_text` может быть `None`
для `Address`, `Response`, `Unreachable`, `NoQuic`. Блок
`main.rs:23645-23674`:

```rust
if outcome.plan_text.is_none()
    && r2o_discovery_trial_time_available(runner_started.elapsed())
{
    ...
    let mut queue = FallbackQueue::new_owned_search_with_tried(&discovery_tried);
    ...
    if let Some((arm, candidate)) = next {
        outcome.plan_text = Some(candidate);
        ...
    }
}
```

Здесь нет проверки `result.verdict`, `address_failure` или
`owned_opaque_fallback`. `known_plans_allowed` (`main.rs:30249-30257`)
закрывает только блок известных планов, но не этот fallback. Ветка
`r2o_discovery_volume_recovery_eligible` (`main.rs:29749-29755`) тоже
не помогает: для `Address`/`Response` она сразу возвращает `false`.

**Почему это критично.** `Address` означает, что данные к адресу не
проходят; `Response` — что не проходит TLS-ответ; `Unreachable` — что
нет TCP. Ни один из этих случаев не лечится разрезом ClientHello или
fake-пакетом. Но R2O всё равно проверяет до 49 запасных плеч (комментарий
`main.rs:16369`, общий cap 67). Для `Response` каждое плечо может
завершиться полным таймаутом; для `Address` — серией бесполезных
соединений. Это одновременно задержка, CPU, conntrack и износ канала.

**Минимальное исправление.** Ввести один предикат:

```rust
fn content_search_allowed(verdict: Verdict, timed_out: bool, direct_clear: bool) -> bool {
    !timed_out
        && !direct_clear
        && matches!(verdict,
            Verdict::Prefix | Verdict::WholePacket | Verdict::Opaque
            | Verdict::Inconclusive | Verdict::Flaky | Verdict::Poisonable)
}
```

и использовать его и для known plans, и для `FallbackQueue`. Для
`Address`/`Response` выполнять только адресное действие: quarantine
endpoint, второй A/AAAA, другая семья, сообщение «содержимым не
обходится». Для `Unreachable` — только проверка маршрута/контроля, без
plans.

**Wiki.** [Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md)
(«бан по адресу», «TLS по адресу») и
[inspectors](https://vzvbllsxjz.zapret.moe/DPI/tspu-inspectors-checkers-2026.md)
(`SYN DROP`, `TLS DROP`) требуют сначала назвать этаж, а уже потом
выбирать лечение.

**Стенд.** `scripts/test-geneva-midpoint-netns.sh --lan-discovery` с
origin, который принимает TCP, но не отвечает TLS ни на целевое, ни на
контрольное имя (сценарий `response_cut`). Ожидание: `Response`, ноль
запасных плеч, quarantine/переключение адреса, время до решения
< 5 с. Сейчас: `Response` + до 49 плеч.

**Критерий приёмки.** В диагностике появился счётчик
`fallback_after_terminal_verdict = 0`; для `Address`/`Response` число
кандидатных проб не растёт; общее время задачи не превышает времени
классификатора.

### 5.2. `TLS-HTTP-STATUS` — статус HTTP не отличает обмен от доступа

**Что видно.** `fetch.rs:2797-2803`:

```rust
let mut application_verified = complete
    && parser.status() >= 200
    && !cloudflare_challenge
    && !matches!(http_outcome,
        R2oFetchHttpOutcome::Blocked | R2oFetchHttpOutcome::LegalDenial);
```

`r2o_request_page_budget_from_state` (`fetch.rs:441-579`) для полного
ответа с валидным обрамлением выставляет `R2oRequestPageLevel::Application`
при любом `status != 0`, включая 401/403/404/429/503. Существующий тест
`fetch.rs:7101-7186` прямо утверждает:

```rust
assert_eq!(result.status, 403);
assert!(result.complete);
assert!(result.application_verified);
```

`main.rs:11476-11495` принимает `200..600`, а
`r2o_discovery_attempt_result` (`main.rs:13149-13178`) превращает это в
`ResultKind::Application`. Дальше `Outcomes` сохраняет успех и повышает
ранг (`discovery/outcomes.rs:971-985`), а `bind_confirmed` создаёт
привязку.

На direct-clear пути всё наоборот: `r2o_discovery_settle_direct_http`
(`main.rs:5909-5927`) проверяет `rx.direct_complete`, а
`r2o_fetch_result_is_direct_complete` требует 2xx (`fetch.rs:860-868`).
Полный 403 даёт `direct_clear=false` и `retry_after=15s`. Следующий
поток снова проходит классификатор, снова получает `Clear`, снова
volume-проверку и снова 15 секунд. Это цикл «TLS проходит, HTTP 403,
повторить».

**Почему это риск.** 403 — это не только «сайт сам закрыт для России»
(Gemini), но и WAF, авторизация, rate limit, RST-заглушка без текста РКН.
Полный 404 бывает нормальным ответом gateway. 429/503 — перегрузка или
антибот. Считать всё это `Application` значит:
- сохранять план, который не дал доступа;
- останавливать Discovery на ложном успехе;
- на direct path бесконечно повторять 15-секундный цикл.

**Минимальное исправление.** Ввести `R2oAccessOutcome`:
`Success` (2xx/3xx/101, с учётом ожидаемого статуса пути),
`Redirect` (3xx с проверкой Location), `Denied` (401/403/407/451),
`RateLimited` (429), `ServerError` (5xx), `Challenge`, `BlockPage`,
`Incomplete`. `Application` выдавать только для `Success`/`Redirect`;
`Denied`/`RateLimited`/`ServerError` — `ProtocolResponse` без обучения,
с длинным cooldown. Для known gateway-путей (например, корень
Discord) разрешить ожидаемый 404 явно, а не глобально.

**Wiki.** [Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md)
разделяет «сайт не работает сам», «бан по адресу» и «обрыв»;
[Gemini](https://vzvbllsxjz.zapret.moe/DPI/gemini-tls-drop-claim-check-october-2026.md)
показывает 403 от самого сервиса;
[verify-strategy](https://vzvbllsxjz.zapret.moe/Zapret2/verify-strategy.md)
требует проверять полный обмен в реальном приложении.

**Стенд.** Локальный TLS-origin (`scripts/qemu-platform/tls-origin.py`)
с режимами `status=200/403/404/429/503` и полным/частичным телом.
Проверить два пути: candidate trial и direct clear. Ожидание: 403 —
`ProtocolResponse`, привязки нет, direct path не повторяет 15 с;
404 на ожидаемом gateway — `Success`; 429 — пауза, не обучение.

**Критерий приёмки.** В каталоге нет новых `level: 3` после 4xx/5xx;
`time_to_first_plan` для 403 не растёт; число повторов direct path
падает.

### 5.3. `DISC-CLUSTER-REUSE` — `cluster_id` не применяется при выборе

**Что видно.** `matching_domain_group` (`main.rs:6134-6155`) строит ключ:

```rust
let key = GroupKey {
    transport,
    family: target.family,
    shape: ...,
    probe_path: ...,
    network_id: ...,
    client_profile: ...,
    ..GroupKey::default()   // cluster_id = 0
};
```

`GroupKey::fits` (`catalog.rs:402-432`) считает 0 wildcard:

```rust
&& (self.cluster_id == 0 || observed.cluster_id == 0
    || self.cluster_id == observed.cluster_id)
```

Поэтому группа, сохранённая с `cluster_id=7`, совпадает с целью, у
которой `cluster_id` не передан (0). Тест
`groups.rs:683-713` проверяет обратное:

```rust
assert!(match_domain(&state, "new.youtube.com", &cluster7).is_some());
assert!(match_domain(&state, "new.youtube.com", &cluster8).is_none());
```

Но production-путь передаёт не `cluster7`/`cluster8`, а wildcard 0.
Значит, заявленное в `W2-14` «matching используют это» верно только для
прямого вызова `match_domain` с ненулевым ключом, а не для
`matching_domain_group`/раннего SYN.

**Почему это риск.** Wiki `DPI/ggc-googlevideo-how-it-works` и
`DPI/ttk-youtube-ggc-october-2026` показывают, что соседние адреса
одной /24 могут быть разными группами серверов и вести себя по-разному.
План, подтверждённый на `ham11s03`, может быть выбран для `sof02s30`;
он будет проверен, но это лишняя проба и ложное «групповое» знание.
Для `Address`/`Response` это особенно плохо: план, который не помог на
одном узле, переносится на другой.

**Минимальное исправление.** Заполнять `cluster_id` в ключе
`matching_domain_group` через
`catalog::cluster_id_for_endpoint(&target.endpoint, "tls"/"quic",
shape, target.tcp_profile())`. Сначала искать точный кластер; только
если его нет — wildcard-группу. То же для `r2o_early_tcp_candidate` и
sibling-ранжирования. Добавить тест через `matching_domain_group`, а не
только через `match_domain`.

**Wiki.** [GGC](https://vzvbllsxjz.zapret.moe/DPI/ggc-googlevideo-how-it-works.md)
и [TTK](https://vzvbllsxjz.zapret.moe/DPI/ttk-youtube-ggc-october-2026.md)
показывают разные группы серверов внутри одной /24; перенос между ними
без проверки не обоснован.

**Стенд.** Две группы `cluster7`/`cluster8` с разными планами; цель в
`cluster8`. Ожидание: выбран план cluster8 или wildcard, но не
cluster7. Сейчас: cluster7.

### 5.4. `DISC-SINGLE-PROOF` — один успех даёт `level: 3`

**Что видно.** `bind_confirmed` (`discovery.rs:1925-1941`) для новой
привязки всегда пишет `level: 3`. `r2o_confirm_discovery_outcome`
(`main.rs:11832-11843`) принимает результат, если
`r2o_family_recovery_decision == Verified`; для `Application` это один
полный ответ. Цикл кандидата (`main.rs:13680-13685`) выходит, как только
`Verified`, поэтому дополнительные `R2O_DISCOVERY_CANDIDATE_VERIFY_RETRIES`
(`main.rs:16368`) не используются. В комментарии к `W2-40` уже
записано требование «три раза на свежих соединениях и объём», но в
коде обязательных трёх подтверждений нет.

**Почему это риск.** При «через раз» или при ложном 403 первый ответ
может быть случайным. Привязка `level: 3` сразу становится сильной:
её использует ранний SYN/preflight и точное повторное применение
(`r2o_early_tcp_candidate`, `matching_saved_bootstrap_candidates`).
Клиентский TLS-алерт может позднее понизить/отозвать привязку
(`discovery/outcomes/client.rs:195-240`), но до этого пройдёт лишний
неудачный поток.

**Минимальное исправление.** Первый `Application` от probe-источника
сохранять как `level: 2` («предварительно»), `level: 3` — после второго
независимого `Application` на новом соединении или после
`verified_by=CLIENT`. Использовать уже существующие `verified_by`,
`successes`, `source`. Не увеличивать общий бюджет: +1–2 пробы только
при создании новой привязки.

**Wiki.** [verify-strategy](https://vzvbllsxjz.zapret.moe/Zapret2/verify-strategy.md)
требует трёх открытий на свежих соединениях и объёма;
[Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md) относит
к «надёжно работают» только стратегии, прошедшие такую серию.

**Стенд.** Origin с режимом «первое соединение 200, следующие — RST»;
ожидание: после одного 200 нет `level: 3`, есть предварительная запись;
после второго 200 — `level: 3`. Сейчас: `level: 3` после первого.

### 5.5. `DISC-PROPS-GATE` — property-вопросы отключены там, где они нужны

**Что видно.** `props_eligible` (`main.rs:30258-30262`):

```rust
let props_eligible = !timed_out
    && result.verdict == Verdict::Opaque
    && r2o_discovery_transport(&target) == 6
    && !measured_arm
    && !search_owned;
```

`search_owned` (`main.rs:13910-13915`) истинно, если `raw_usable` и нет
ошибок RST-правил. На Linux `raw_supported()` обычно истинно, поэтому
для типичного `Opaque` `props_eligible=false`. В результате R2O не
задаёт 5 property-вопросов (`main.rs:23216-23250`), а идёт в 49-плечевой
fallback (`main.rs:23645`). Property-путь остаётся для случая, когда
raw недоступен/сломан, то есть ровно наоборот ожидаемому.

**Почему это риск.** Property-вопросы — это 5 проб + один
синтезированный план; fallback — до 49 плеч. Для `Opaque` разница
почти на порядок. Это не ошибка классификации, а ошибка выбора
направления: R2O платит за перебор там, где может спросить коробку.

**Минимальное исправление.** Разрешать props при `Opaque && TCP &&
!measured_arm`, независимо от `search_owned`, если остаток бюджета
позволяет 5 вопросов + 1 кандидата. Если props не дали плана —
переходить к fallback. Сохранить текущий gate как аварийный
(`R2O_DISABLE_PROPS=1`).

**Wiki.** [DPI analysis pipeline](https://vzvbllsxjz.zapret.moe/DPI/dpi-analysis-pipeline.md)
описывает свойства этапов; [Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md)
показывает, что сначала выбирают вид блокировки, а не перебирают всё
подряд.

**Стенд.** `Opaque`-сценарий с raw self-test OK; считать пробы и время
до первого плана. Ожидание: 5–6 проб вместо 20–49; при
неудаче — fallback.

### 5.6. `TLS-ADDRESS-RESPONSE` — `Response` не становится адресным отказом

Подтверждено кодом и историческим `W2-23`: `address_failure`
выставляется только для `Verdict::Address` (`main.rs:30269`),
`r2o_discovery_retry_after` для `Response` возвращает `None`
(`main.rs:28694-28713`), поэтому endpoint идёт в общий failure-backoff
45 с (далее до 5 минут). Dead-address cache (`main.rs:18705-18816`) для
`Response` не вызывается. Плюс новый пункт 5.1: fallback всё равно
запускается.

Минимальное исправление: ввести `address_response_filter` для
`Response` при молчащем контроле; quarantine как `Address`, но с
отдельным reason; для имя-специфичного ответа (контроль проходит)
оставить отдельный флаг и не смешивать. Wiki: [TLS-IP filter](https://vzvbllsxjz.zapret.moe/DPI/tspu-tls-ip-filter-tcp-window-october-2026.md)
и [Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md)
(«TLS по адресу»). Стенд: origin принимает TCP,
подтверждает ClientHello, но не отдаёт TLS ни цели, ни `example.com`.
Ожидание: один address switch, ноль fallback, сообщение «содержимым не
обходится».

### 5.7. `DISC-TRANSPORT-LOCAL` — локальная ошибка выдаётся за недоступность цели

`dial_probe_target_mode` (`response.rs:806-856`) любую ошибку
`connect`/`to_socket_addrs` заворачивает в `ProbeError::Transport`.
`run_with_backend_progress` (`classify.rs:2246-2266`) для
не-таймаута ставит `Verdict::Unreachable` с текстом «нет TCP до цели».
Сюда попадают `ENETUNREACH`, `EHOSTUNREACH`, `EADDRNOTAVAIL`, `EMFILE`,
`EACCES` — локальные проблемы маршрута/ресурсов, а не решение фильтра.
`dns_resolved_route` (`dns_health.rs:300-337`) умеет отличать
`NoRoute`, но в TCP-классификаторе не используется.

Минимальное исправление: разложить `ProbeError` на `Local`, `NoRoute`,
`RemoteTimeout`, `RemoteRefused`; `Unreachable` оставить только для
удалённого отказа, `NoRoute`/`Local` — `Inconclusive`/`LocalError` без
повторного поиска. Добавить route-preflight перед классификатором.
Wiki: [inspectors](https://vzvbllsxjz.zapret.moe/DPI/tspu-inspectors-checkers-2026.md)
(`SYN DROP` против `Unlikely`) и
[DPI pipeline](https://vzvbllsxjz.zapret.moe/DPI/dpi-analysis-pipeline.md)
(этаж IP/маршрута). Стенд: netns с удалённым маршрутом к цели и
контрольный адрес; ожидание `NoRoute`, не `Unreachable`.

### 5.8. `DISC-DNS-POLICY` — `127.0.0.1` не становится DNS-политикой

`classify.rs:2192-2201` при `allow_loopback=false` и адресе
`127.0.0.1`/`::1`/`0.0.0.0` пишет причину «цель указывает на localhost —
мерить нечего, проверь как резолвится имя», но **не меняет вердикт**.
`ClassifyResult::new` инициализирует `Verdict::Flaky`
(`classify.rs:1623-1627`), поэтому результат — `Flaky`, а
`r2o_discovery_retry_after` для `Flaky` даёт 15 секунд
(`main.rs:28705-28709`). AGENTS требует фиксировать такой ответ как
DNS-политику, а не сбой R2O.

Минимальное исправление: отдельный `Verdict::DnsPolicy` (или
`LocalAddress` и для TCP), reason с именем и ответом resolver,
`retry_after=None`/длинный cooldown, отображение в панели как
«DNS-политика». Wiki:
[Blockcheck DNS](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md) и
[перехват DNS](https://vzvbllsxjz.zapret.moe/DPI/tspu-dns-nsdi-dnat-august-2026.md).
Стенд: resolver возвращает `127.0.0.1` для имени; ожидание: один
информативный результат, ноль TCP-проб.

### 5.9. `DISC-ADDRESS-CLEAR` — адресный `Clear` не проверяет приложение

`r2o_discovery_address_direct_clear` (`main.rs:29744-29746`) возвращает
`true` для `direct_clear && address_key`, и runner выходит до
volume/HTTP (`main.rs:23206-23209`). Классификатор для адресной цели
проверяет только сырой ServerHello, без сертификата и ALPN. Если
on-path устройство или «заглушка» отвечает ServerHello, R2O считает
адрес прямым, хотя `fetch` мог бы отвергнуть сертификат.

Минимальное исправление: для адресной цели считать `Clear` только
после полного TLS Finished (или `fetch.verified_tls_only`), а лучше —
после одного прикладного ответа; иначе `ProtocolResponse`/`Inconclusive`.
Wiki: [Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md)
(«чужой сертификат», «TLS по адресу»). Стенд: TCP/TLS-ответчик с чужим
сертификатом; ожидание: не `direct_clear`.

### 5.10. `DISC-CONTROL-SINGLE` — одно контрольное имя, один проход

`main.rs:30050` использует `disk.rzd.ru` как единственный контроль.
В full-семантике `control_ok = measured.pass > 0`
(`classify.rs:2464-2468`), то есть достаточно одного успеха из серии.
Если контрольное имя само попадает под фильтр (например, на foreign IP
действует whitelist/SNI-политика), классификатор уходит в
`Inconclusive` или `Address` (`classify.rs:2651-2658`).

Минимальное исправление: два контроля — нейтральный `example.com` и
RU/whitelist-имя; требовать хотя бы один стабильный (2/3), фиксировать
`control_source` в результате. Wiki:
[Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md)
использует контроль `example.com` и имя в другом регистре;
[inspectors](https://vzvbllsxjz.zapret.moe/DPI/tspu-inspectors-checkers-2026.md)
отказывается от вывода при сломанном контроле. Стенд: блокировка только
контрольного имени; ожидание `Inconclusive`, не `Address`; после смены
контроля — корректный вердикт.

### 5.11. `DISC-QUIC-INITIAL` — «нет QUIC» и «QUIC Initial режут» смешаны

`main.rs:39851-39899`: если контрольный Initial молчит, но Version
Negotiation отвечает, ставится `Verdict::NoQuic` с текстом «хост не
обслуживает HTTP/3». VN доказывает, что QUIC-слушатель есть; значит,
молчание Initial — это фильтр Initial/размера, а не отсутствие
сервиса. R2O возвращает `Ok(None)` и не предлагает QUIC-план.

Минимальное исправление: отдельный `QuicInitialBlocked`; разрешить один
проверенный QUIC-план (split/fragment) или паузу с повторной пробой;
`NoQuic` оставить только когда VN тоже молчит и контроль подтверждает
отсутствие UDP-пути. Wiki:
[QUIC/ТСПУ](https://vzvbllsxjz.zapret.moe/DPI/tspu-disable-quic-chrome.md)
и [TLS-IP filter, раздел QUIC](https://vzvbllsxjz.zapret.moe/DPI/tspu-tls-ip-filter-tcp-window-october-2026.md).
Стенд: VN-only responder; ожидание `QuicInitialBlocked`.

### 5.12. `DISC-NEGATIVE-PROOF` — гипотеза о 7-дневном подавлении не подтверждена

Проверялась мысль, что `r2o_http_failed_completion`
(`main.rs:10047-10074`) с `failed/no-server-response` надолго подавляет
план. Формально он ставит `ResultKind::Rejected`, но
`HttpSearchOutcome.evidence` используется только в
`r2o_note_session_result` (`main.rs:33913`), а `record_session`
(`discovery/outcomes.rs:780-807`) обновляет только диагностику, не
`Entry.rejected_at`. История `Outcomes` наполняется через
`Completion::commit`/`record`, куда HTTP-search этот исход не передаёт.
Поэтому 7-дневного подавления здесь нет; гипотеза отклонена. Это
полезное разделение: диагностический отказ HTTP-search не становится
негативным опытом каталога. Wiki:
[verify-strategy](https://vzvbllsxjz.zapret.moe/Zapret2/verify-strategy.md)
и [Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md)
разделяют «проверка не прошла» и «стратегия не работает».

### 5.13. `TLS-CLEAR-CONFIRM` — строгая проверка `Clear` не используется

`ClassifyOptions::default` (`classify.rs:1426-1455`) содержит
`confirm_clear: false`; production-путь (`main.rs:30162-30177`) его не
включает. Строгая ветка `confirm_clear` (`classify.rs:2279-2337`) с
двумя дополнительными пробами и проверкой `Flaky` существует, но
работает только в тестах/явном R2O-пути. `Clear` в production — это
3/3 базовых пробы.

Минимальное исправление: включить `confirm_clear` для холодного
Discovery без точной/групповой привязки (не для каждого потока), либо
явно записать в документации, почему 3/3 достаточно. Wiki:
[verify-strategy](https://vzvbllsxjz.zapret.moe/Zapret2/verify-strategy.md)
требует нового соединения и повторов. Стенд: фильтр пропускает 3
соединения, затем режет; ожидание: `Flaky`/повтор, не `Clear`.

### 5.14. `DISC-BINDING-ADDRESS` — name-привязка не хранит адрес/кластер

`Binding` (`catalog.rs:313-354`) содержит `target`, `port`, `family`,
`transport`, `shape`, `tcp_profile`, `probe_path`, но не IP и не
`cluster_id`. Точная name-привязка применяется ко всем адресам имени;
`r2o_early_tcp_candidate` (`main.rs:10398-10560`) проверяет host/family/
shape, а не endpoint, кроме `kind=addr`. Для CDN с разными GGC-узлами
это может применить план, подтверждённый на одном узле, к другому.
Клиентский TLS-алерт/`FLOW_UNFIT` позднее корректирует, но ценой потока.

Минимальное исправление: хранить `last_endpoint`/`cluster_id` как
подсказку и требовать повторного подтверждения при смене кластера
(или хотя бы понижать `level` до 2). Не раздувать каталог: один
скаляр на привязку. Wiki:
[GGC](https://vzvbllsxjz.zapret.moe/DPI/ggc-googlevideo-how-it-works.md)
и [TTK](https://vzvbllsxjz.zapret.moe/DPI/ttk-youtube-ggc-october-2026.md)
показывают, что имя и адрес узла нужно проверять раздельно. Стенд: два
адреса одного имени, один закрыт; ожидание — повторное подтверждение
при смене кластера/адреса, а не слепое применение старой привязки.

### 5.15. `TLS-ACK` — `POLLIN` не равен подтверждению ClientHello

`probe_client_hello_ack` (`response.rs:1135-1223`) возвращает `Acked`
при `TIOCOUTQ == 0` или при `poll_until(POLLIN)`. `poll_once`
(`response.rs:1277-1301`) возвращает `true` при любом событии, не
проверяя `SO_ERROR` и не читая байт. Поэтому RST, FIN и TLS-алерт
неотличимы от ACK, а ветка `Verdict::Response` получает ложное
доказательство. Это подтверждает исторический `W2-25`.

Минимальное исправление: при `POLLIN` читать первый байт через
`MSG_PEEK`; TLS-запись/алерт — `Replied`, `recv=0`/`ECONNRESET` —
`Closed`; `Acked` — только по `TIOCOUTQ == 0` и `SO_ERROR == 0`.
Wiki: [inspectors](https://vzvbllsxjz.zapret.moe/DPI/tspu-inspectors-checkers-2026.md)
(`TLS RST`, `TLS DROP`, `TLS ALERT`) и
[Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md)
(«TLS молчит»). Стенд: accept+close, accept+RST, accept+ServerHello;
ожидание — `Closed`, `Closed`/`Replied`, `Acked`. Сейчас: `Acked` во
всех трёх случаях.

## 6. Ошибочные переходы состояний

| Сейчас | Условие | Что должно быть | Почему |
|---|---|---|---|
| `Address` → fallback | `plan_text=None`, время есть | `Address` → quarantine/address switch, без fallback | данные к адресу не проходят |
| `Response` → fallback + 45 с | контроль молчит, hello ACK | `Response` → address_response_filter/quarantine | ответ режется, content не поможет |
| `Unreachable` → fallback | нет TCP, время есть | `Unreachable` → route/control, без fallback | plans не создают TCP |
| `Clear` + HTTP 403 | TLS прошёл, HTTP 403 | `ProtocolResponse`/`Denied`, не `Application`; не 15 с | полный ответ ≠ доступ |
| `Application` на 403/404/429/5xx | полный ответ | `ProtocolResponse`, без обучения | WAF/geo/rate limit/server error |
| `Flaky` → `Application` после одного прохода | первый ответ 200 | предварительная привязка level 2 | «через раз» |
| `cluster7` → `cluster8` | wildcard 0 | точный cluster8 или wildcard | область опыта |
| `127.0.0.1` → `Flaky` | loopback target | `DnsPolicy`, no retry | AGENTS |
| `NoQuic` при VN pass | Initial молчит, VN отвечает | `QuicInitialBlocked` | сервис есть, Initial режут |

## 7. Недостающие сигналы

1. **Класс HTTP-доступа** (2xx/3xx/401/403/404/429/5xx/challenge/blockpage)
   и ожидаемый статус для пути. Сейчас есть только «полный ответ».
2. **Сертификат и ALPN на этапе классификатора.** `fetch` проверяет,
   но `classify`/`direct_clear` — нет.
3. **Тип TLS-алерта** (`unrecognized_name`, `handshake_failure`,
   `bad_certificate`) — сейчас `FatalAlert` без описания.
4. **Локальный/удалённый транспорт**: `NoRoute`, `LocalError`,
   `RemoteRefused`, `RemoteTimeout` вместо одного `Unreachable`.
5. **DNS-политика**: сравнение ответов resolver'ов, `127.0.0.1`,
   `0.0.0.0`, NXDOMAIN, подмена.
6. **Адрес/кластер в привязке**: `last_endpoint`, `cluster_id`,
   `network_id` для name-привязок.
7. **Число независимых подтверждений** и `verified_by` в решении о
   `level`/раннем применении.
8. **Признак «контроль сам сломан»**: если контроль не проходит,
   результат должен быть `Inconclusive`, а не `Address`.
9. **Полный прикладной обмен для media/voice**: `Application` не
   означает playback/voice; `VERIFY-VIDEO-SOURCE` уже фиксирует это.
10. **Метрика «fallback после терминального вердикта»** и
    «props vs fallback» — иначе улучшения не проверить.

## 8. Минимальный план улучшений

### P0 — точность и устранение дорогих ошибок

| # | Что | Файлы | Ожидаемый эффект | Проверка |
|---|---|---|---|---|
| P0-1 | Гейт fallback/known plans по вердикту | `main.rs:23645-23674`, `30249-30269` | минус до 49–67 проб на `Address`/`Response`/`Unreachable` | счётчик `fallback_after_terminal_verdict=0` |
| P0-2 | `R2oAccessOutcome`; `Application` только 2xx/3xx/101; 4xx/5xx — `ProtocolResponse` | `fetch.rs:2797-2803`, `main.rs:11476-11495`, `13149-13178` | меньше фантомных привязок, нет 15-секундного цикла | стенд 403/404/429/503 |
| P0-3 | `cluster_id` в ключе выбора группы; exact → wildcard | `main.rs:6134-6155`, `catalog.rs:402-432` | меньше межкластерных переносов | тест cluster7/8 через `matching_domain_group` |
| P0-4 | Предварительный `level: 2` до второго `Application`/клиента | `discovery.rs:1925-1941`, `main.rs:13680-13685` | меньше ложных сильных привязок | «первое 200, далее RST» |
| P0-5 | ACK только по `TIOCOUTQ==0`; `POLLIN` — `Replied`/`Closed` | `response.rs:1135-1223` | меньше ложных `Response` | accept+close/RST/ServerHello |

### P1 — меньше проверок и лучше диагноз

| # | Что | Файлы | Ожидаемый эффект |
|---|---|---|---|
| P1-1 | Property-вопросы первыми при `Opaque` | `main.rs:30258-30262` | 5–6 проб вместо 20–49 |
| P1-2 | `LocalError`/`NoRoute` вместо `Unreachable` | `response.rs:806-856`, `classify.rs:2246-2266` | корректный диагноз, меньше повторов |
| P1-3 | `DnsPolicy` для `127.0.0.1`/`0.0.0.0` | `classify.rs:2192-2201` | нет повторных TCP-проб |
| P1-4 | `Response` → address_response_filter/quarantine | `main.rs:30269`, `18705-18816` | один address switch вместо 45-с циклов |
| P1-5 | Проверка сертификата/ALPN для адресного `Clear` | `main.rs:23206-23209` | меньше ложного direct-clear |

### P2 — устойчивость и наблюдаемость

| # | Что | Файлы | Ожидаемый эффект |
|---|---|---|---|
| P2-1 | Два контроля, 2/3 | `classify.rs:2428-2488`, `main.rs:30050` | меньше ложных `Address` |
| P2-2 | `QuicInitialBlocked` | `main.rs:39851-39899` | QUIC-план для Initial-фильтра |
| P2-3 | `last_endpoint`/`cluster_id` в name-привязке | `catalog.rs:313-354` | точная область опыта |
| P2-4 | `confirm_clear` для холодного пути | `classify.rs:1426-1455`, `2279-2337` | меньше ложных `Clear` |

**Что не делать.** Не включать `wssize`/`wssize_ramp` как runtime-обход:
по правилам проекта они исключены. Не хардкодить домены и GGC-имена.
Не переносить план только по совпадению IP или первого ярлыка без
проверки на цели. Не увеличивать общий cap 67/240 с без измерения.

<a id="cls-stand"></a>

## 9. Контролируемый стенд

База: `scripts/test-geneva-midpoint-netns.sh --lan-discovery`,
`scripts/qemu-platform/tls-origin.py`, `nft`/`tc` в netns. Клиент —
отдельный netns, R2O datapath/controller — в среднем, origin — в
третьем. На каждом сценарии фиксировать: вердикт, `ResultKind`,
`APPLIED`, TCP ACK, TLS, полный HTTP, число проб, время, запись в
каталог, повтор на новом соединении.

| # | Сценарий | Ожидаемый вердикт | Ожидаемое направление | Что доказать |
|---|---|---|---|---|
| S1 | origin 200, полное тело | `Clear` | direct clear, без плана | базовый контроль |
| S2 | RST после ClientHello по SNI | `Prefix`/`WholePacket`/`Poisonable` | разрез/fake, план | план обходит имя |
| S3 | молчание после ClientHello | `Prefix`/`WholePacket` | разрез, план | имя/адрес раздельно |
| S4 | проходит только целый ClientHello | `WholePacket` | план whole | матчер целого пакета |
| S5 | обрыв на 16–20 КБ | volume cut | план + полный обмен | объём, не только TLS |
| S6 | TCP OK, TLS-ответа нет для цели и контроля | `Response` | address switch, **без fallback** | P0-1/P1-4 |
| S7 | TCP OK, данные нейтрального имени не ACK | `Address` | quarantine, **без fallback** | P0-1 |
| S8 | HTTP 403 после TLS 200 | `ProtocolResponse`/`Denied` | без привязки, без 15-с цикла | P0-2 |
| S9 | HTTP 404 на ожидаемом gateway | `Application`/`Success` | привязка допустима | ожидаемый статус |
| S10 | HTTP 429/503 | `ProtocolResponse` | пауза, не обучение | P0-2 |
| S11 | DNS `127.0.0.1` | `DnsPolicy` | без TCP-проб | P1-3 |
| S12 | нет локального маршрута | `LocalError`/`NoRoute` | без fallback | P1-2 |
| S13 | QUIC VN отвечает, Initial молчит | `QuicInitialBlocked` | QUIC-план/пауза | P2-2 |
| S14 | контрольное имя заблокировано | `Inconclusive` | не `Address` | P2-1 |
| S15 | первое соединение 200, следующие RST | `Flaky`/предварительно | без `level: 3` | P0-4 |

**Критерии приёмки серии.** Для S6/S7/S12 число fallback-проб = 0;
для S8 нет новой `level: 3`; для S11 нет TCP-проб; для S15 нет
`level: 3` после первого ответа; для S2–S5 полный HTTP-ответ на
новом соединении, а не только `APPLIED`. Повторить три раза с чистым
каталогом и один раз с накопленным; сравнить число проб и время до
первого плана.

## 10. Приложение: проверки и ограничения

- `git log --oneline -2` → `f4d8181`, `fbfb7bd`.
- `git show --stat f4d8181` → только `AGENTS.md`, `docs/README.md`,
  `docs/audit/{findings,evidence}.md`, `tools/progress_audit.py`.
- `cargo test -p r2o-controller --lib tx_packet_budget_repeats_complete_gets_on_the_same_tls_connection`
  на Windows: сборка не доходит до теста, `error calling dlltool
  'dlltool.exe': program not found` (`getrandom`/`windows-sys`). Это
  ограничение окружения, не результат теста. Сам тест
  `fetch.rs:7101-7186` в исходниках утверждает `403 → application_verified`.
- Первичные выводы о поведении — из текущего кода и существующих
  unit-тестов. Полевая браузерная матрица 3× выполнена 10 декабря после
  сборки исправлений; QEMU/netns-сценарии раздела 9 не выполнялись и
  остаются программой отдельной проверки.
- Для каждого нового ID в `findings.md` добавлена запись; источники,
  точные строки и сценарии — в `evidence.md`, раздел `CLS`.

## 11. Стоит ли отказываться от fallback 49?

Короткий ответ: **полностью — нет; как безусловный generic-перебор после
вердикта — да.** Лестница полезна для холодного `Opaque`, когда каталог,
группа, sibling, property-план и переносимый рецепт не дали ответа. Она
вредна, когда классификатор уже доказал `Address`/`Response`/
`Unreachable`, когда есть более дешёвый property-план или когда она
повторяется на том же endpoint без нового сигнала.

<a id="cls-fallback49"></a>

### 11.1. Что именно называется «49»

`FallbackQueue::next_candidate` (`r2o_fallback.rs:147-165`) наполняет
очередь пачками по 8 и допускает индексы `< 53`. `arm()`
(`r2o_fallback.rs:194-255`) устроен так:

| Индексы | Семейство | Кол-во | Назначение |
|---|---|---:|---|
| 0–3 | chunk 8/16/32/64 | 4 | резать ClientHello на короткие сегменты |
| 4 | seqovl 1 | 1 | наложение одного байта |
| 5–7 | badsum + repeats/gap | 3 | fake-подобные повторы |
| 8–9 | disorder / disorder pos 2 | 2 | обратный порядок |
| 10–11 | badsum/repeats/seq_shift | 2 | сдвиг последовательности |
| 12–13 | badsum + fake_between | 2 | вставка между сегментами |
| 14–15 | seqovl_exact | 2 | точное наложение |
| 16 | oob | 1 | urgent data |
| 17–22 | seqovl_exact + decoy + TTL | 6 | точное наложение с приманкой |
| 23–36 | фиксированные seqovl 2…681 | 14 | длины наложения |
| 37–52 | badsum + repeats/gap | 16 | комбинации повторов и пауз |

Итого до 53 индексов: 4 chunk + 49 не-chunk. Комментарий бюджета
`main.rs:16369` считает «49 fallback arms», потому что первые четыре
chunk-плеча относит к быстрой части. Для конкретной формы и `send_cap`
часть `seqovl_exact` может быть отброшена `plan_from_arm`
(`r2o_fallback.rs:419-431`), поэтому фактическое число кандидатов
зависит от ClientHello и окна. Это не «49 одинаковых попыток»: это
разные семейства, но внутри 37–52 много близких вариантов
`badsum/repeats/gap`.

### 11.2. Когда лестница реально нужна

- **Холодный `Opaque` без каталога, группы и sibling.** Классификатор
  доказал, что содержимое важно, но не нашёл границу/префикс. Здесь
  generic-плечи — единственный путь, кроме property-вопросов.
- **Нет `client_hello` или `send_cap` неизвестен.** Property-план может
  не собраться; лестница остаётся резервом.
- **Первый быстрый кандидат (pad64 seed) не подошёл.** `r2o_pad64_seed`
  (`r2o_fallback.rs:264-281`) уже стоит перед очередью; лестница — следующий
  уровень.
- **Нужна проверка редкого семейства** (oob/disorder/seqovl_exact), если
  есть соответствующий сигнал или известный опыт.

### 11.3. Когда лестница вредна

- **`Address`/`Response`/`Unreachable`.** Содержимое не участвует;
  любые 49 плеч заведомо не могут помочь. Это `DISC-VERDICT-FALLBACK`.
- **`Clear` + HTTP 4xx/5xx.** Проблема в приложении/доступе, а не в
  ClientHello; перебор только маскирует её.
- **Есть property-план.** 5 вопросов + 1 кандидат дешевле 49 плеч;
  текущий гейт `!search_owned` отключает этот путь на Linux
  (`DISC-PROPS-GATE`).
- **Есть переносимый рецепт из истории.** `r2o_preferred_discovery_recipe`
  вызывается после первого fallback-кандидата (`main.rs:23904-24058`),
  хотя подтверждённый рецепт обычно точнее generic-плеча.
- **Повтор на том же endpoint без нового сигнала.** `Response` уходит в
  failure-backoff 45 с (`main.rs:28694-28713`); полная лестница может
  повторяться, пока не истечёт время задачи.
- **Нет `APPLIED` на нескольких плечах подряд.** Это признак
  неверного семейства/формы/маршрута, а не того, что нужно перебрать
  ещё 40 вариантов.

### 11.4. Рекомендуемая политика

Не удалять лестницу, а разделить её на две:

1. **Fast ladder, 8 плеч:** индексы 0–7 (chunk 8/16/32/64, seqovl 1,
   badsum gap 20/80, repeats 7). Это дешёвые и наиболее общие приёмы;
   они покрывают SNI-разрез, короткую сборку и базовый fake.
2. **Deep ladder, остальные 45:** только при `Opaque`/`Inconclusive`,
   после fast ladder, property-плана и переносимого рецепта; с
   отдельным бюджетом (например, 8–12 плеч или 20–30 с), а не с общим
   cap 67. Полные 45 — только в диагностическом/ручном режиме.

Дополнительно:

- **Гейт по вердикту** до входа в очередь: `Prefix`, `WholePacket`,
  `Opaque`, `Inconclusive`, `Flaky`, `Poisonable`; не `Address`,
  `Response`, `Unreachable`, `Clear`, `NoQuic`, `LocalAddress`.
- **Порядок:** известные планы → группа/sibling → property-план →
  переносимый рецепт/многоразрезный порядок → fast ladder → deep ladder
  (только `Opaque`). Объёмная проверка остаётся отдельной веткой для
  `Clear`/обрыва 16 КБ. Сейчас generic fallback стоит раньше
  `r2o_preferred_discovery_recipe`, это стоит поменять.
- **Ранняя остановка по стадии:** 4 плеча подряд без `APPLIED` — стоп;
  4 плеча с `APPLIED`, но без TLS — стоп (проблема в ответе/адресе);
  `Handshake` без HTTP — уходить в объёмную проверку, а не в ещё 40
  плеч.
- **Не повторять одинаковые семейства:** после двух `badsum+repeats`
  с одинаковым результатом не проверять все 16 комбинаций 37–52.
- **Учитывать `send_cap`/форму:** `seqovl_exact` не предлагать, если
  hello не помещается в окно; `oob` — только если он поддержан
  исполнителем; `disorder` — только при признаке перестановки.
- **Ранжировать по истории:** счётчики успехов по семейству/arm в
  диагностике; generic-плечи с нулевой историей не ставить выше
  подтверждённого рецепта. Без доменных хардкодов.

### 11.5. Что ускорит подбор

| Мера | Ожидаемый эффект | Стоимость |
|---|---|---|
| Гейт fallback по вердикту | убирает 49–67 проб на `Address`/`Response`/`Unreachable` | S, без новых проб |
| Property-план первым | 5 вопросов + 1 план вместо 49 плеч | S, 5–6 проб |
| Fast ladder 8 | worst case падает с 49 до 8 при быстром успехе | S |
| Рецепт/группа раньше fallback | подтверждённый план находится без перебора | S |
| Early-stop по стадии | прекращает перебор при отсутствии `APPLIED`/TLS | S/M |
| Deep ladder 8–12 с отдельным бюджетом | ограничивает хвост 45 плеч | S |
| Кэш отрицательного результата по scope | не повторять тот же перебор каждые 45 с | M |
| Счётчики попаданий по arm | pruning по фактам, без доменов | M |

**Чего не делать.** Не параллелить TLS-пробы к одному SNI: Wiki
`DPI/tspu-false-blocks-june-2026` описывает заморозку при >3 TLS-сессиях
за 60 с; это ускорит только появление ложного блока. Не заменять
лестницу `wssize`: он исключён правилами. Не удалять deep ladder
полностью: для редкого `Opaque` она остаётся последним доказательством.

### 11.6. Проверка

Стенд S2–S5 из раздела 9: для каждого сценария считать
`fallback_arms`, `probes`, `time_to_first_plan`, `APPLIED`, TLS, полный
HTTP. Сравнить три режима: текущий 49, fast 8, fast 8 + deep 8–12.
Критерий: fast 8 не теряет ни одного успешного сценария из S2–S5;
deep нужен не более чем в одном сценарии; на S6/S7/S12 — 0 fallback.
Дополнительно прогнать холодную матрицу 3× по правилам AGENTS.

## 12. Итоговая оценка

R2O уже умеет различать большинство транспортных и TLS-причин лучше,
чем типичный автоподбор. Но между «я понял, что происходит» и «я
перестал делать бесполезное» остаётся разрыв:

- вердикт `Address`/`Response`/`Unreachable` не запрещает fallback;
- полный HTTP-ответ считается доступом;
- область кластера записана, но не применяется при выборе;
- один успех считается сильным доказательством;
- property-вопросы отключены в самом частом Linux-случае.

Если исправить только P0-1…P0-4, Discovery перестанет тратить десятки
проб на заведомо бесполезные цели, перестанет сохранять планы по 403 и
будет точнее переносить опыт. Это минимальный набор с наибольшим
отношением пользы к риску; он не требует нового движка, доменных
исключений или `wssize`.

### 12.1. Состояние после цикла 10 декабря

Реализованы и проверены на aarch64 P0-1 (гейт fallback по вердикту,
включая `Clear`/`NoQuic`/`LocalAddress`), P1-1 (property-вопросы при
доступном raw) и P0-3 в части выбора группы (`cluster_id` передаётся в
`matching_domain_group`). P0-2 закрыт только для прямого пути: полный
401/403/407/429/5xx получает десятиминутный отдых вместо 15-секундного
цикла; различение `Application`/`ProtocolResponse` в candidate path и
тест `403 → application_verified` остаются открытыми. P0-4, P0-5,
P1-2…P1-5, P2 и сужение fallback 49 не входили в этот цикл.

Сборка `r2o-20261210-audit` на базе `origin/main` `3a23e8d`
развёрнута заменой существующих файлов. Холодная матрица 3×: YouTube
video 1/3 → 2/3 (в успешных прогонах первый кадр и 12 с
воспроизведения), LinkedIn 2/3 → 3/3, YouTube home 2/3 → 3/3,
probes 691 → 390, targets 71 → 89, plans 9 → 6. Rutracker, Rutor.info
и Instagram показали 2/3 из-за одновременного внешнего замедления во
втором прогоне; остальные страницы без подтверждённых регрессий.
x.com и ntc.party недоступны на обоих плечах, Discord voice/stream
требует авторизации. Подробные протоколы —
[CLS-18](evidence.md#ev-cls-18).
