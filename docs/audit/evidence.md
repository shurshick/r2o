# Доказательства и протоколы аудита R2O

Срез исходных отчётов взят из ревизии `515f471`. Технические предположения, статусы и номера строк внутри протоколов относятся к указанным историческим ревизиям. Итоги сверки с текущим кодом приведены в [реестре находок](findings.md).

## Оглавление

- [Методики, ревизии и источники](#ev-method)
- [Разбор TLS и прикладных исходов](#ev-tls)
- [Ранний выбор и перенос опыта](#ev-group)
- [Стендовые эксперименты и полевая приёмка](#ev-field)
- [Проверка веб-панели](#ev-panel-ui)
- [Платформенная приёмка](#ev-platform)
- [NFQUEUE, CPU, память и размер](#ev-resources)
- [Углублённый аудит классификации и выбора планов](#ev-cls-00)
- [Происхождение записей](#ev-sources)
- [Указатель Wiki](#ev-wiki-index)

<a id="ev-method"></a>

## Методики, ревизии и источники

[Связанные находки](findings.md#method)

- [W1-00 · Аудит Zapret Wiki для сетевого движка R2O](#ev-w1-00)
- [W1-01 · Метод](#ev-w1-01)
- [W1-02 · Статус](#ev-w1-02)
- [W1-16 · Журнал проверок](#ev-w1-16)
- [W1-35 · Источники](#ev-w1-35)
- [W2-00 · Повторный аудит Zapret Wiki для сетевого движка R2O](#ev-w2-00)
- [W2-18 · Источники аудита 2](#ev-w2-18)
- [W2-50 · Проверки и журнал](#ev-w2-50)
- [W2-51 · Изученные статьи Wiki](#ev-w2-51)
- [W1-03 · Короткий вывод](#ev-w1-03)
- [W1-04 · Ранжирование](#ev-w1-04)
- [W1-05 · Уже покрыто — не дублировать](#ev-w1-05)
- [W2-01 · Короткий вывод](#ev-w2-01)
- [W2-20 · Ранжированная таблица новых находок](#ev-w2-20)

<a id="ev-w1-00"></a>

### W1-00 · Аудит Zapret Wiki для сетевого движка R2O

Источник [W1](#src-w1), строки 1–22.

Дата: 2026-12-07. Рабочие записи аудита. База кода — рабочее дерево `E:\r2o`
(без коммита). Источник знаний — <https://vzvbllsxjz.zapret.moe/>;
Markdown-исходники страниц загружены в
`E:\r2o-work\wiki\`.

Цель: найти **алгоритмические** улучшения TCP/TLS, UDP/QUIC и обработки
видео YouTube/Discord, сопоставить их с `raw`, `tcp_order`, `tls_record`,
`Discovery`, `voice_discovery`, `r2o_quic` и выдать ранжированный список
того, чего в R2O действительно нет.

Ограничения аудита:

- готовые конфигурации Zapret и WinDivert не переносятся;
- `wssize`/`wssize_ramp` исключены приказом по проекту; статья используется
  только как объяснение поведения DPI, не как рекомендация;
- найденное сначала проверяется по коду; если механизм уже есть, он попадает
  в раздел «уже покрыто», а не в список улучшений;
- численные оценки влияния — экспертные, не измеренные; для каждой есть
  план измерения.

<a id="ev-w1-01"></a>

### W1-01 · Метод

Источник [W1](#src-w1), строки 23–44.

1. По `llms.txt` выбраны статьи по YouTube/GGC, BlockCheck, `wssize`,
   TCP-окну, сегментации, Discord/STUN и проверке стратегий; каждая нужная
   страница скачана как Markdown с хоста пользователя
   (`vzvbllsxjz.zapret.moe`) и прочитана целиком или по ключевым разделам.
   Полный корпус `llms-full.txt` не скачивался.
2. Механизмы из статей сопоставлены с кодом по цепочке
   `plan.rs → plan/apply.rs → wire.rs` и по точкам `Discovery`
   (`classify.rs`, `response.rs`, `raw_probe.rs`, `outcomes.rs`), а не по
   названиям модулей.
3. Для каждого совпадения проверено, есть ли уже исполнение, измерение,
   сохранение и перенос; если есть — механизм отнесён в «уже покрыто».
4. Остались только места, где код либо явно отказывает (например,
   `tcp_order.rs:130`, `control.rs:3014`), либо возвращает неразличимый
   исход (`Inconclusive`). Для каждого предложен минимальный алгоритм и
   проверка.

Важная оговорка: Wiki сама называет часть материалов наблюдениями
пользователей, а не документацией производителя ТСПУ. Поэтому все находки
ниже — гипотезы для стенда, а не готовые рецепты.

<a id="ev-w1-02"></a>

### W1-02 · Статус

Источник [W1](#src-w1), строки 45–57.

- [x] Прочитаны ключевые статьи Wiki (YouTube/GGC, BlockCheck, wssize,
      TCP-окно, сегментация, Discord/STUN, проверка стратегий).
- [x] Сверка с кодом `raw`, `tcp_order`, `tls_record`, `Discovery`,
      `voice_discovery`, `r2o_quic`; механизмы-дубликаты вынесены отдельно.
- [x] Ранжированный список и критерии проверки.
- [x] Проверены на ПК: 126 тестов библиотеки `r2o-core`, 9 тестов TLS,
      разбор `modern.hex` и поведения `near_end`.
- [ ] Прототип находки 3 (`probe_client_hello_ack`) и юнит-переходы.
- [ ] Linux netns/QEMU-прогоны по плану ниже.
- [ ] Полевая приёмка 3×YouTube и Discord (вход, обновление, голос, стрим).

<a id="ev-w1-16"></a>

### W1-16 · Журнал проверок

Источник [W1](#src-w1), строки 664–713.

Выполнено на этой машине (Windows, Rust 1.98, без Linux netns/QEMU):

```text
cargo test -p r2o-core --lib tls:: --no-fail-fast
  9 passed; 0 failed; 120 filtered out

cargo test -p r2o-core --lib --no-fail-fast
  126 passed; 0 failed; 3 ignored
```

Разбор профиля `crates/r2o-controller/src/profiles/modern.hex`
(собственный парсер, без зависимостей):

```text
total=1530 record_type=0x16 ver=0x0301 record_len=1525
hs_type=0x01 hs_len=1521
sni=__SNI__
key_share: 0x0a0a/1 (GREASE), 0x11ec/1216 (X25519MLKEM768), 0x001d/32
legacy.hex = 210 байт, r2o_rx_fake.hex = 680 байт
```

Проверка `ClientHelloRecordSplit::near_end` на этом профиле (отдельный
бинарник, `r2o-core` как path-зависимость):

```text
hello_len=1530
record_end=Some(1530)
sni=Some([97, 98, 46, 116, 101, 115, 116])   // ab.test
split_full=Some((1520, 1530))
split_first_1400=None
split_first_1440=None
split_first_1460=None
split_first_1500=None
```

Вывод: для 1 530-байтового приветствия разрез записи возможен только по
полному буферу; любой первый сегмент до 1 500 байт даёт `None`.

Что **не** выполнялось и почему:

- `scripts/test-nfq-netns.sh`, `test-tcp-order-nfq.sh`,
  `test-discord-discovery-nfq.sh`, `r2o-quic-silence-netns.sh` — требуют
  Linux с root/NFQUEUE; на Windows-хосте без WSL недоступны;
- QEMU-платформы Keenetic/OpenWrt — требуют образов и QEMU;
- полная полевая приёмка 3×YouTube — требует браузера и сети.

Поэтому все критерии ниже — план проверки, а не выполненный результат.

<a id="ev-w1-35"></a>

### W1-35 · Источники

Источник [W1](#src-w1), строки 1046–1096.

Wiki (Markdown, локальные копии в
`E:\r2o-work\wiki\`):

1. `Zapret/youtube.md` — три области: YouTube TCP, QUIC, GoogleVideo.
2. `Zapret/Blockcheck.md` — категории проверок, таблица «имя × адрес»,
   контроль `example.com` и имя другими буквами, видео-серверы, окно,
   «обрыв после 16 КБ».
3. `Zapret/wssize.md` — момент срабатывания, множитель фиксируется на
   соединение, `wssize_ramp`, цена; используется только как объяснение DPI.
4. `Zapret/Zapret-v72.2.md` — флаги TCP, IP ID, `wssize-forced-cutoff`.
5. `Zapret2/desync/tcpseg.md`, `multisplit.md`, `multidisorder.md` —
   сегментация, `pos`, `seqovl`, MSS, повторные передачи.
6. `Zapret/discord.md` — `updates.discord.com`, `discord.media`, STUN.
7. `Zapret/ToDo/preset_discord_media_stun.md` — `--filter-l7=discord,stun`.
8. `DPI/ggc-googlevideo-how-it-works.md` — выбор узла, `rrN`, регистр SNI,
   QUIC→TCP.
9. `DPI/googlevideo-pcap-analysis-ttk-october-2026.md` — цена обхода,
   задержка первого байта, повторные передачи.
10. `DPI/tspu-tls-ip-filter-tcp-window-october-2026.md` — фильтр по адресу,
    `16 03 03`, окно, слепое пятно BlockCheck, память 10 минут, NextDNS.
11. `DPI/ttk-youtube-ggc-october-2026.md` — инцидент ТТК, кэши, порции,
    `--out-range=-d2` и два сегмента PQ-приветствия.
12. `Zapret/manual/zapret2_02.md` — seq/ack, окно, MSS, retransmission.
13. `Zapret2/verify-strategy.md` — почему проверка `curl` обманывает,
    F5 не создаёт новое соединение.
14. `DPI/dpi-analysis-pipeline.md`, `DPI/tspu-inspectors-checkers-2026.md` —
    порядок проверок DPI и что измеряют чекеры.

Код R2O (ключевые точки):

- `crates/r2o-core/src/tls.rs:148,213` — `complete_sni`, `near_end`.
- `crates/r2o-datapath/src/tls_record.rs:88,262` — пересчёт SEQ/ACK и тест
  префиксов.
- `crates/r2o-datapath/src/tls_record_runtime.rs:155-236` — запуск потока.
- `crates/r2o-datapath/src/hold.rs:13-17` — лимиты сборки ClientHello.
- `crates/r2o-core/src/plan.rs:1010-1027` — запрет совмещения записи.
- `crates/r2o-controller/src/tcp_order.rs:128-147` — рецепт одного разреза.
- `crates/r2o-controller/src/discovery/outcomes.rs:41,716-733` — исходы и
  стоимость.
- `crates/r2o-controller/src/discovery/generated_recipe.rs:11-24` — виды
  рецептов, включая `TlsRecord(tail)`.
- `crates/r2o-controller/src/classify.rs:1447,2315,2465,2581` — вердикты.
- `crates/r2o-controller/src/response.rs:88,633,1070` — зонды.
- `crates/r2o-datapath/src/control.rs:3002-3015` — IPv6 без адреса.
- `crates/r2o-controller/src/r2o_quic_http3.rs:17,247` — реестр портов.
- `crates/r2o-controller/src/main.rs:6264-6352` — соседние планы Discord.
- `crates/r2o-controller/src/voice_discovery.rs:6-35,56-100` — голос.
- `docs/discovery-roadmap.md` — Stage 2–4, baseline QEMU, бюджеты.

<a id="ev-w2-00"></a>

### W2-00 · Повторный аудит Zapret Wiki для сетевого движка R2O

Источник [W2](#src-w2), строки 1–34.

Дата: 2026-12-08. База кода: `origin/main` `a5ef7fe` (2026-12-08 12:04 UTC).
Раздел «Аудит 2» ниже проверен на `0a8869f` (2026-12-08, после внедрения
группового переноса).
Предыдущий аудит: [первый аудит](#ev-w1-00) (последняя ревизия
`05c8b96`). Рабочая копия для сверки: `E:\r2o-push`; сетевой движок в этом
аудите не изменялся.

Источник знаний: <https://vzvbllsxjz.zapret.moe/>. Скачаны `llms.txt`
(128 307 байт) и `llms-full.txt` (10 870 014 байт). Полный корпус разобран на
331 статью (7 186 982 символа) по маркерам `<!-- URL -->`; каталог и статьи
сохранены в `E:\r2o-work\wiki\full`, индекс — `E:\r2o-work\wiki\index.txt`.
Изучались не только статьи из предыдущего аудита, но и новые/обновлённые
материалы по DPI/ТСПУ, TLS/JA4, TCP-окну, QUIC, YouTube/GGC, Discord,
Telegram/MTProxy, ложным блокировкам, NFQUEUE и ограничениям оборудования.

Ограничения:

- это аудит кода и документации, а не полевые измерения. Все утверждения о
  причинах ухудшения, вероятности срабатывания и выигрыше помечены как
  гипотезы, если они не подтверждены запуском;
- на Windows-хосте `cargo test -p r2o-controller` не собирается: отсутствует
  `dlltool.exe` для `getrandom`/`windows-sys`, а кросс-сборка
  `x86_64-unknown-linux-musl` требует `x86_64-linux-musl-gcc`. Поэтому тесты
  контроллера, netns/QEMU и полевая матрица в этом аудите не выполнялись;
- `cargo test -p r2o-core --lib` выполнен: 142 passed, 0 failed, 3 ignored;
  отдельно `cargo test -p r2o-core --lib tls::` — 13 passed. Это подтверждает
  текущее состояние разбора TLS и `ClientHelloRecordSplit::at_prefix`, но не
  заменяет проверку контроллера;
- готовые пресеты Zapret, хардкод доменов и `wssize`/`wssize_ramp` не
  предлагаются. Там, где Wiki использует малое окно для диагностики, ниже
  предложен контроль по имени/адресу и ACK, а не подмена окна.

<a id="ev-w2-18"></a>

### W2-18 · Источники аудита 2

Источник [W2](#src-w2), строки 559–571.

- `DPI/ggc-googlevideo-how-it-works` — `rrN`, GGC-поды, выбор узла по DNS,
  разные адреса одного `sn-...`.
- `DPI/ttk-youtube-ggc-october-2026` — первые запросы к новому GGC-узлу,
  сбросы/повторы, деградация после нескольких секунд.
- `DPI/tspu-tls-ip-filter-tcp-window-october-2026` — память TCP-кортежа
  порядка 10 минут, фильтр ответа по адресу.
- `DPI/tspu-dns-nsdi-dnat-august-2026`, `DPI/nsdi-domain-removal-2026` —
  подмена/удаление DNS-ответов, почему нужен локальный DNS-прокси.
- `Zapret2/profile-independence`, `Zapret2/filter`, `Zapret2/verify-strategy` —
  профиль/фильтр и обязательная проверка плана на каждой цели.

<a id="ev-w2-50"></a>

### W2-50 · Проверки и журнал

Источник [W2](#src-w2), строки 1098–1128.

Связано с находками [VERIFY-PROBE-RATE](findings.md#verify-probe-rate).

Выполнено на Windows, Rust 1.98:

```text
cargo test -p r2o-core --lib --no-fail-fast
  142 passed; 0 failed; 3 ignored

cargo test -p r2o-core --lib tls:: --no-fail-fast
  13 passed; 0 failed; 132 filtered out

cargo test -p r2o-controller hello_ack_tests --lib
  build failed: dlltool.exe not found (getrandom/windows-sys)
```

Разбор `modern.hex` собственным парсером:

```text
total=1530 record_type=0x16 record_len=1525 sni_offset=137
```

Что не выполнялось и почему:

- тесты контроллера — нет `dlltool.exe`; кросс-сборка на musl — нет
  `x86_64-linux-musl-gcc`;
- netns/QEMU-сценарии — требуют Linux с NFQUEUE и root;
- полевая матрица 3×YouTube/Discord/Telegram — требует браузера, роутера и
  чистой сессии; в этом аудите не проводилась;
- A/B тегов 3 декабря и 8 декабря — не проводился; кандидаты выше помечены
  как гипотезы.

<a id="ev-w2-51"></a>

### W2-51 · Изученные статьи Wiki

Источник [W2](#src-w2), строки 1129–1169.

Ключевые (полный корпус — 331 статья). Разделы, не относящиеся к сетевому
движку R2O (FIDO, root, Clash, Hysteria, sing-box, VLESS/Xray, premium,
virus, TOTP и политические материалы DPI), просматривались только на предмет
пересечения с DPI/TLS/Telegram и в находки не включены.

- `DPI/DPI`, `DPI/dpi-analysis-pipeline` — воронка DPI, TTL/JA3/JA4,
  сертификат, метаанализ, ML.
- `DPI/tspu-tls-ip-filter-tcp-window-october-2026` — фильтр TLS по адресу,
  TCP-окно, память 10 минут, NextDNS, QUIC.
- `DPI/ttk-youtube-ggc-october-2026`, `DPI/ggc-googlevideo-how-it-works`,
  `DPI/googlevideo-pcap-analysis-ttk-october-2026` — GGC, выбор узла,
  медленный источник, потери.
- `DPI/tspu-false-blocks-june-2026`, `DPI/subnet-whitelist-blocking-2026`,
  `DPI/tspu-whitelist-cloudflare-june-2026` — ложные блокировки, И-цепочка,
  подсети Cloudflare/Amazon.
- `DPI/rkn-tan-ne-strashnaya-oktyabr-2026`, `DPI/vps-full-ip-block-tspu-november-2026`
  — что реально блокируют в 2026, адреса/подсети, IPv6.
- `DPI/browser-ja4-fingerprint-block`, `DPI/curl-impersonate`,
  `DPI/chrome-cnsa-flag-bypass` — JA4 и проверка стратегий.
- `DPI/nextdns-doh-sni-block-october-2026`, `DPI/tspu-dns-nsdi-dnat-august-2026`,
  `DPI/google-dns-8888-block-july-2026` — DNS/DoH и перехват.
- `DPI/tspu-disable-quic-chrome`, `DPI/rdp-ecodpi` — QUIC и RST/SNI.
- `Zapret/Blockcheck` — виды блокировок, таблица «имя × адрес», TLS по
  адресу, повторные проверки, Discord-карточка.
- `Zapret/wssize` — только как объяснение фильтра; не предлагается.
- `Zapret2/out-range`, `Zapret2/payload`, `Zapret2/filter`,
  `Zapret2/profile-independence`, `Zapret2/ts-and-fooling`,
  `Zapret2/verify-strategy` — границы стратегий, payload, выбор профиля,
  честная проверка.
- `Zapret2/desync/multisplit`, `multidisorder`, `fake`, `tcpseg`, `oob`,
  `syndata` — механизмы, с которыми сверялся R2O.
- `Zapret/discord`, `Zapret/telegram-calls`, `Zapret/mtproto/05-censorship`,
  `Zapret/mtproto/10-telemt-logs-dpi` — Discord/Telegram.
- `mtproxy/telegram-wss-transport`, `mtproxy/telegram-wss-limits`,
  `mtproxy/ja4-sni-client-side` — WSS,
  16 КБ, DC203, JA4.
- `Zapret/zapret-22-stable-october-2026`, `Zapret/hostlist`, `Zapret/ipset` —
  изменения Zapret 22 и выбор по спискам (справочно).

<a id="ev-w1-03"></a>

### W1-03 · Короткий вывод

Источник [W1](#src-w1), строки 58–100.

Первый аудит выделил восемь пробелов на фоне уже доступных SYN-проб, split/fake/seqovl/OOB, TCP-order, границ TLS-записей, QUIC AEAD и `quicdeny`, голосового Discovery и обучения. Список реализованных механизмов с точками входа приведён в [W1-05](#ev-w1-05).

| № первого аудита | Конкретный исход и доказательства |
| --- | --- |
| 1 | Многоразрезный план до 8 разрезов терял переносимость, когда сохранялся только как точная привязка endpoint+host. [W1-07](#ev-w1-07) |
| 2 | GGC мог отвечать с паузой около 2,9 с и выдавать порции со скоростью 0,5–1,6 Мбит/с при быстрых ACK. [W1-08](#ev-w1-08) |
| 3 | Нейтральная проба отправляла один байт, поэтому не различала подтверждение настоящего ClientHello без TLS-ответа. [W1-09](#ev-w1-09) |
| 4 | `modern.hex` содержал 1 530 байт, из которых 1 216 отводилось под key_share X25519MLKEM768. Исходная проверка требовала цельную TLS-запись и исключала совмещение разреза записи с другими действиями. [W1-10](#ev-w1-10) |
| 5 | Обёртка `find_family` отбрасывала адрес для IPv6. [W1-11](#ev-w1-11) |
| 6 | QUIC учитывал ранее занятый порт 480 с. Для TCP память пути оставалась гипотезой длительностью порядка 10 минут. [W1-12](#ev-w1-12) |
| 7 | Перенос по марке сервиса мог смешивать updates, API, Gateway и media. [W1-13](#ev-w1-13) |
| 8 | Вместо контроля с изменённым регистром целевого SNI использовался контроль `example.com`. [W1-14](#ev-w1-14) |

<a id="ev-w1-04"></a>

### W1-04 · Ранжирование

Источник [W1](#src-w1), строки 101–126.

Веса: открытие YouTube — 30 %, воспроизведение — 40 %, Discord Voice — 30 %.
Оценки 1–5 — ожидаемое влияние, не измерение.

| # | Улучшение | YouTube открыть | YouTube видео | Discord Voice | Итог | Трудоёмкость | Риск |
|---|---|---:|---:|---:|---:|---|---|
| 1 | Перенос многоразрезных TCP-order стратегий | 4 | 4 | 2 | **3,4** | средняя | низкий |
| 2 | Исход «источник медленный» для видеосоединения | 2 | 5 | 2 | **3,2** | средняя | низкий |
| 3 | Отдельный исход «ClientHello подтверждён, ответа нет» | 4 | 3 | 2 | **3,0** | низкая | низкий |
| 4 | Ранний разрез TLS-записи по границе сегмента (PQ) | 4 | 3 | 2 | **3,0** | средняя | средний |
| 5 | IPv6-адресные привязки в выборе плана | 3 | 4 | 1 | **2,8** | низкая | низкий |
| 6 | Память кортежа для TCP-повторов | 3 | 3 | 2 | **2,7** | низкая | низкий |
| 7 | Роли Discord: updates / api / gateway / media | 1 | 2 | 5 | **2,6** | низкая | низкий |
| 8 | Контроль SNI в другом регистре | 2 | 2 | 1 | **1,7** | низкая | низкий |

Порядок реализации (по возрастанию риска, не по баллу):
**3 → 1 → 4 → 2 → 5 → 6 → 7 → 8**. Находки 3, 1 и 4
дают наибольшую пользу при наименьшем риске; 2, 5 и 6 требуют новых
измерений.

Пояснение к баллу 1: это не «пробиваемость» сама по себе, а скорость и
устойчивость открытия — меньше холодных поисков на каждый новый узел GGC и
каждый новый голосовой узел. Именно этого требует накопление каталога между
попытками.

<a id="ev-w1-05"></a>

### W1-05 · Уже покрыто — не дублировать

Источник [W1](#src-w1), строки 127–161.

| Механизм | Где в R2O | Вывод |
|---|---|---|
| Базовая SYN-проба и лестница из 53 arms | `main.rs:13980,13998`, `r2o_fallback.rs:194,260` | Есть; не предлагать заново |
| split / fake / seqovl / OOB / ipfrag / udplen / pace / segment | `plan.rs:142-169`, `plan/apply.rs`, `wire.rs` | Есть; DSL ограничен, но механизмы на месте |
| TTL/autottl, TCP flags, ack/window/dataofs/ip_len | `plan.rs:112-132`, `wire.rs:203-237` | Есть |
| Границы TLS-записей | `tls_record.rs`, `tls_record_runtime.rs`, Stage 4 в `discovery-roadmap.md` | Есть; улучшение только про PQ/ранний путь |
| Рецепт границ TLS-записей | `GeneratedRecipe::TlsRecord` (`generated_recipe.rs:11-24`) | Есть; не предлагать заново |
| TCP-order forward/reverse/mixed | `tcp_order.rs:149-171`, `plan/apply.rs:528` | Есть; улучшение про перенос |
| QUIC: AEAD-open Initial, CRYPTO reorder, Retry, qsplit/qdeny | `r2o-core/src/quic.rs:141,331`, `engine.rs:2624` | Есть; глубже типичного Zapret |
| QUIC silence → авто-`quicdeny` | `r2o_quic.rs:21`, `main.rs:31813,32785` | Есть; не предлагать «отключить QUIC» |
| Discord IP Discovery 25×3, точная привязка addr/port | `voice_discovery.rs:6-7,56-100` | Есть; голос не дублировать |
| STUN Binding + RTP proof | `voice_measure.rs:1032`, `r2o_voice.rs:216,329` | Есть |
| Прямой проход: пометка и снятие привязки после двух clear | `discovery.rs:1694`, `update_direct_clear_bindings` | Есть; не предлагать как новое |
| Обучение: исходы, стоимость, свежесть, veto, client fatal alert | `outcomes.rs:41,716`, `main.rs:11485` | Есть; улучшение про охват семейств |
| Ранняя оценка «нейтральный ACK» | `response.rs:1070`, `classify.rs:2465` | Есть; улучшение про настоящее приветствие |
| DNS: отдельный lifecycle, отрицательные ответы, DoH | `dns_inventory`, `dns_probe`, раздел аудита в `discovery-roadmap.md` | Есть; не смешивать с TCP-ранжированием |
| Ограничение desync одной попыткой | `engine.rs:981-1051` (`sends_left = n_out + 1`, `plan_done`) | Есть; повторный desync на каждый запрос не нужен |
| QUIC-ветка YouTube | `r2o_quic.rs`, `quic_replay.rs`, `r2o_quic_http3.rs` | Есть; отдельная находка не требуется |

Отдельно: `syndata` в R2O есть только как проба (`raw_probe.rs:1326`), а в
рантайм-план не выражается (`classify.rs:728`). Это осознанное ограничение,
а не находка: базовую SYN-пробу проект уже ставит на первый SYN.

`raw` в R2O — не модуль desync, а отправитель: `RawSocket` (`raw.rs:44`),
PMTU и маршрут (`:150-181`), фрагменты IPv4/IPv6 (`:664-1080`). Поэтому
находки 1, 3 и 4 меняют `plan/engine/tls`, а `raw` затрагивается только
косвенно — через лимит посылки и MTU.

`r2o_quic` в R2O глубже типичного Zapret: настоящий AEAD-разбор Initial,
переупорядочивание CRYPTO, Retry, `qsplit`/`qdeny` и HTTP/3-проба. Отдельного
улучшения для QUIC в этот список не попало; единственное — метрика
`source_limited` для видео по QUIC, она вынесена за рамки находки 2.

<a id="ev-w2-01"></a>

### W2-01 · Короткий вывод

Источник [W2](#src-w2), строки 35–68.

Повторная сверка подтвердила материализацию многоразрезного TCP-order и разрез TLS по префиксу. Классификация ClientHello после ACK появилась, а точность ACK и реакция на малое окно остались открытыми. Состояние пяти перенесённых вопросов зафиксировано в [W2-31](#ev-w2-31), изменения трёх найденных механизмов — в [W2-34](#ev-w2-34), [W2-35](#ev-w2-35) и [W2-36](#ev-w2-36).

Девять новых находок сведены в [W2-20](#ev-w2-20). Ключевые темы этого среза — verifier с AES-128 и X25519 и сохранение `PROBE` без клиентского исхода, `Verdict::Response` вне пути мёртвых адресов, 13 измеряемых свойств с повторами и лестница до 49 плеч. Заморозки 120 и 600 с перенесены в гипотезу о темпе поиска. [Профиль verifier](#ev-w2-22) · [Адресный отказ](#ev-w2-23) · [Темп проб](#ev-w2-24)

<a id="ev-w2-20"></a>

### W2-20 · Ранжированная таблица новых находок

Источник [W2](#src-w2), строки 580–596.

Приоритеты: работоспособность → скорость Discovery → стабильность → CPU/RAM →
размер. Оценки пользы — экспертные, не измеренные.

| # | Механизм Wiki | Текущее состояние R2O | Конкретный недостаток | Файлы и строки | Предлагаемое улучшение | Ожидаемая польза | Трудоёмкость | Риск регрессии | Способ проверки |
|---|---|---|---|---|---|---|---|---|---|
| 1 | JA4/JA3 и проверка стратегии: `DPI/browser-ja4-fingerprint-block`, `DPI/curl-impersonate`, `Zapret2/verify-strategy` | Discovery подтверждает HTTPS через `fetch` с собственным rustls-профилем; привязка сохраняется как `PROBE`/`PROBE_HANDSHAKE` | Проверяющий клиент не повторяет ClientHello браузера: другой набор шифров, расширений и key_share. Фильтр по JA4 может пропустить проверку и заблокировать браузер (или наоборот) | `crates/r2o-controller/src/r2o_tls.rs:139-170`; `crates/r2o-controller/src/fetch.rs:2291`; `crates/r2o-controller/src/main.rs:10626-10645, 10897-10901`; `crates/r2o-controller/src/initial_https_recovery.rs:46-94` | Для обычной проверки использовать сохранённый ClientHello клиента (функция `r2o_verify_tls_replayed_client_hello` уже есть), либо явно проверять несколько браузерных профилей. Новую привязку считать предварительной до `APPLIED` + ServerHello реального клиента | Меньше ложных подтверждений и ложных direct-clear; выше доля планов, которые действительно работают в браузере | Средняя | Средний | QEMU-фильтр, блокирующий только JA4 rustls и пропускающий Chrome/Firefox; прогнать холодный поиск и сравнить `verified_by`/исходы. В поле — JA4 через `tls.browserleaks.com` и три чистые сессии |
| 2 | Фильтр TLS по адресу и TCP-окну: `DPI/tspu-tls-ip-filter-tcp-window-october-2026`, `Zapret/Blockcheck` («TLS по адресу: режут ответ сервера») | Ветка `hello-ack` ставит `Verdict::Response`, если контроль молчит, а ClientHello подтверждён | `Response` не выставляет `address_failure`; `dead_addresses` не пополняется; план не ищется, но endpoint снова и снова повторяется по 45-секундному backoff. Этот исход не попадает в путь мёртвых адресов; другие DNS-кандидаты могут ставиться отдельно, но сам endpoint не карантинится | `crates/r2o-controller/src/classify.rs:2489-2591`; `crates/r2o-controller/src/main.rs:29257-29280`; `crates/r2o-controller/src/main.rs:27377-27404`; `crates/r2o-controller/src/main.rs:27702-27719` | Ввести отдельный `address_response_filter` (или считать `Response` при молчащем контроле адресным отказом): помечать endpoint мёртвым, выбирать другой DNS-кандидат, не запускать перебор планов. Для имя-специфичного ответа (`control` проходит) — отдельный флаг и проверка другого адреса | YouTube/GGC: меньше повторов на заведомо закрытый адрес, быстрее переход на рабочий узел; меньше проб и ложных поисков | Низкая | Низкий | QEMU/netns: сервер принимает TCP и ACK’ает данные, но не отдаёт TLS ни для цели, ни для `example.com`; ожидать `address_response_filter`, мёртвый адрес и успех на втором адресе без 67 проб |
| 3 | «Сибирская» И-цепочка: `DPI/tspu-false-blocks-june-2026`, `mtproxy/ja4-sni-client-side`, `VLESS/dpi-tls-june-2026` | 13 property-проб с 3 повторами, затем запасная лестница; общего ограничителя темпа нет (отдельные повторы имеют gap 20 мс) | Нет ограничения частоты новых TLS-попыток на SNI и нет паузы при `TCP_OK + TLS_FAIL`. Поиск сам может включить заморозку 120 с, а смена длины/формы приветствия под ней — 600 с | `crates/r2o-controller/src/raw_probe.rs:220-331, 855-974`; `crates/r2o-controller/src/classify.rs:2597`; `crates/r2o-controller/src/main.rs:15351, 15433-15435` | Токен-бакет на `(SNI, IP)`: не больше 3 новых TLS-попыток за 60 с с разносом ≥ 350–400 мс. При `TCP_OK + TLS_FAIL` — пауза 120 с и запрет менять ClientHello-профиль/длину до её конца. Сериализовать property-пробы с джиттером | Стабильность холодного поиска: не создавать себе блокировку; меньше «пустых» поисков и многоминутных провалов | Средняя | Средний | QEMU/netns с фильтром из трёх условий (подсеть + Chrome-подобный JA4 + >3 сессий/60 с). Проверить, что R2O не включает заморозку; затем повторить на реальном ресурсе |
| 4 | «ClientHello подтверждён, ответа нет»: `DPI/tspu-tls-ip-filter-tcp-window-october-2026`, `Zapret/Blockcheck` | `probe_client_hello_ack` шлёт настоящий ClientHello и ждёт `TIOCOUTQ == 0` | Любой `POLLIN` (TLS-ответ, RST, FIN) возвращает `Acked`; код не различает ACK данных и закрытие/ответ | `crates/r2o-controller/src/response.rs:1135-1223, 1277-1301`; `crates/r2o-controller/src/classify.rs:2568-2575` | Не считать `POLLIN` подтверждением ACK. Проверять `SO_ERROR`, читать первый байт `MSG_PEEK`: TLS-запись/алерт — `Replied`, RST/FIN — `Closed`; `Acked` только по `TIOCOUTQ == 0` после отправки | Убирает ложный `Response` на закрытых/отвечающих узлах; меньше пропущенных планов и неверных отказов | Низкая | Низкий | Юнит с локальным сервером: (а) accept+close, (б) accept+RST, (в) accept+ServerHello. Ожидать `Closed`/`Replied`, не `Acked`; текущий тест `hello_ack_tests` эти случаи не покрывает |
| 5 | Ложные подтверждения и HTTP-заглушки: `Zapret/Blockcheck`, `DPI/gemini-tls-drop-claim-check-october-2026`, `DPI/tspu-false-blocks-june-2026` | `application_verified` истинно для любого статуса ≥ 200, кроме `Blocked`/`LegalDenial`/Cloudflare-challenge | Полный ответ 401/403/404/429/5xx без признаков портала считается прикладным успехом; план может быть сохранён на странице-отказе WAF/геоблока | `crates/r2o-controller/src/fetch.rs:2797-2803`; `crates/r2o-controller/src/main.rs:10626-10645`; `crates/r2o-controller/src/fetch.rs:5176-5228` | Считать `Application` только 2xx/3xx (и 101 для WebSocket), а 4xx/5xx относить к `ProtocolResponse`/`Unknown`. Сохранять привязку только после 2xx/3xx либо после подтверждения реального клиента | Меньше «фантомных» привязок и повторных поисков; каталог не засоряется планами, которые открывают только заглушку | Низкая | Средний | Юнит-таблица статусов 200/204/301/401/403/404/429/503; QEMU-origin с 403-заглушкой без текста РКН; ожидать отсутствие `Application` и сохранения плана |
| 6 | Постквантовое приветствие и маленькое окно сервера: `DPI/tspu-tls-ip-filter-tcp-window-october-2026`, `DPI/nextdns-doh-sni-block-october-2026` | `probe_client_hello_ack` отправляет полный 1530-байтный `modern.hex`; при `NotAcked` других проб нет | Сервер с окном 1448 байт (NextDNS-подобный) может не подтвердить второй сегмент; проба даёт `NotAcked`/`Inconclusive`, хотя короткое приветствие прошло бы. Разделение «режут большой hello» и «режут адрес» теряется | `crates/r2o-controller/src/response.rs:1135-1223`; `crates/r2o-controller/src/classify.rs:2552-2591`; `crates/r2o-controller/src/hello.rs:637-640`; `crates/r2o-controller/src/profiles/modern.hex` (1530 байт) | При `NotAcked` полного hello и подтверждённом нейтральном ACK повторить пробу коротким legacy/усечённым hello. Если короткий подтверждён, а полный нет — отдельный исход «большой ClientHello/окно»; если и короткий нет — адресный отказ | Корректная классификация PQ/NextDNS и старых TLS 1.2-устройств; меньше ложных `Inconclusive` | Низкая | Низкий | QEMU-origin с окном 1448 и фильтром, дропающим второй сегмент; ожидать отдельный исход и отсутствие полного перебора |
| 7 | JA4 Telegram и WSS-транспорт: `DPI/browser-ja4-fingerprint-block`, `mtproxy/ja4-sni-client-side`, `mtproxy/telegram-wss-transport` | WSS/CF-соединения Telegram используют `verifying_rustls_config()` по умолчанию; в запросе при этом `User-Agent` Chrome 131 | TLS-отпечаток rustls не соответствует заявленному браузеру; статический небраузерный JA4 может быть отличим/заблокирован, а проверка «работает через WSS» не переносится на браузерный профиль | `crates/r2o-telegram/src/ws_client.rs:1718-1731, 670-680, 1197`; `crates/r2o-telegram/src/cf_h2.rs:46` | Измерить JA4 WSS-соединений; для CF/WSS использовать браузерный профиль (или ротацию реальных профилей), согласованный с `User-Agent`. Не менять под активной заморозкой | Telegram WSS/медиа устойчивее к фильтрам по отпечатку; меньше «TCP/TLS прошли, данных нет» | Средняя | Средний | `tls.browserleaks.com/json` для R2O-WSS; QEMU-фильтр, блокирующий rustls-JA4; три сессии Telegram |
| 8 | 16-КБ заморозка туннеля Cloudflare: `mtproxy/telegram-wss-limits`, `mtproxy/telegram-wss-transport` | Медиа-сессия ждёт 20 с (`MEDIA_RESPONSE_TIMEOUT`), затем закрывается; нарезки по 4–8 КБ на границе MTProto-пакета нет | На туннеле, который замирает после ~16 КБ, каждый крупный файл платит 20 с до переключения; 3,5-МБ файл может не догрузиться | `crates/r2o-telegram/src/bridge.rs:29, 637-667`; `crates/r2o-telegram/src/limits.rs:23`; `crates/r2o-telegram/src/splitter.rs` | На CF-туннеле после 4–8 КБ полученных данных закрывать WSS на границе MTProto-пакета и открывать новое соединение (или сразу переключать маршрут по `media_stall`, не ждать 20 с) | Быстрее медиа Telegram через CF; меньше обрывов на больших файлах | Средняя | Средний | QEMU-прокси, замирающий после 16 КБ; скачать 3,5 МБ; сравнить время и число stall-событий |
| 9 | Перенос плана по форме, а не по сервису: `Zapret2/filter`, `Zapret2/profile-independence`, `DPI/rkn-tan-ne-strashnaya-oktyabr-2026` | При молчании TCP `matching_generic_recovery_candidates` возвращает лучший план по числу целей, без совпадения сервиса/зоны | План, подтверждённый на `discord.com`, может быть предложен `rutracker.org` (это прямо закреплено тестом); проверка HTTPS есть, но один успешный запрос не доказывает видео/медиа | `crates/r2o-controller/src/main.rs:6338-6428, 6435-6455, 6159`; вызов после TCP silence — `main.rs:34295-34332` | Ограничить generic-перенос той же регистрируемой зоной/ролью сервиса либо требовать ≥ 2 независимых целей и подтверждение реального клиента; не возвращать generic раньше sibling/family-кандидатов | Меньше ложных планов и лишних проб на незнакомых доменах; холодный поиск остаётся быстрым для настоящих sibling-узлов | Низкая | Средний | Юнит: план Discord не выбирается для rutracker; A/B холодного поиска на неизвестном домене; сравнить число проб и долю отвергнутых привязок |

<a id="ev-tls"></a>

## Разбор TLS и прикладных исходов

[Связанные находки](findings.md#status-open)

- [W2-21 · Подробно по новым находкам](#ev-w2-21)
- [W1-09 · 3. Отдельный исход «ClientHello подтверждён, ответа нет»](#ev-w1-09)
- [W2-36 · «ClientHello подтверждён, ответа нет» (находка 3 прошлого аудита)](#ev-w2-36)
- [W2-25 · 4. `probe_client_hello_ack` считает ACK любой `POLLIN`](#ev-w2-25)
- [W2-23 · 2. Фильтр ответа по адресу не становится адресным отказом](#ev-w2-23)
- [W2-27 · 6. Полное 1530-байтное приветствие и маленькое окно сервера](#ev-w2-27)
- [W2-22 · 1. Проверка плана не тем TLS-клиентом, которым пользуется браузер](#ev-w2-22)
- [W2-26 · 5. Любой HTTP 4xx/5xx считается прикладным успехом](#ev-w2-26)
- [W2-24 · 3. Поиск сам может включать «сибирскую» заморозку](#ev-w2-24)
- [W1-07 · 1. Перенос многоразрезных TCP-order стратегий](#ev-w1-07)
- [W2-34 · Многоразрезный TCP-order (находка 1 прошлого аудита)](#ev-w2-34)
- [W1-10 · 4. Ранний разрез TLS-записи по границе сегмента](#ev-w1-10)
- [W2-35 · Ранний разрез TLS-записи (находка 4 прошлого аудита)](#ev-w2-35)
- [W1-08 · 2. Исход «источник медленный» для видеосоединения](#ev-w1-08)
- [W1-11 · 5. IPv6-адресные привязки в выборе плана](#ev-w1-11)
- [W1-12 · 6. Память кортежа для TCP-повторов](#ev-w1-12)
- [W1-13 · 7. Роли Discord: updates / api / gateway / media](#ev-w1-13)
- [W1-14 · 8. Контроль SNI в другом регистре](#ev-w1-14)
- [W2-28 · 7. Telegram WSS: rustls-JA4 при браузерном `User-Agent`](#ev-w2-28)
- [W2-29 · 8. 16-КБ заморозка CF-туннеля Telegram](#ev-w2-29)
- [Telegram · Переключение с Worker на CF Proxy](#ev-telegram-failover)
- [Telegram · Закрытие WSS после простоя](#ev-telegram-idle-eof)
- [W2-31 · Перенесённые находки, всё ещё не закрытые](#ev-w2-31)
- [W2-32 · Порядок внедрения](#ev-w2-32)
- [W2-33 · Что уже закрыто](#ev-w2-33)
- [W2-37 · Потенциальные причины ухудшения относительно сборки от 3 декабря](#ev-w2-37)
- [W2-48 · Чего не делать](#ev-w2-48)
- [W2-52 · Итог](#ev-w2-52)
- [W1-06 · Почему `wssize`/`wssize_ramp` не предлагаются](#ev-w1-06)

<a id="ev-w2-21"></a>

### W2-21 · Подробно по новым находкам

Источник [W2](#src-w2), строки 597–598.

<a id="ev-w1-09"></a>

### W1-09 · 3. Отдельный исход «ClientHello подтверждён, ответа нет»

Источник [W1](#src-w1), строки 304–390.

Связано с находками [TLS-ACK](findings.md#tls-ack).

**Проблема.** Wiki: фильтр по адресу узнаёт TLS по первым трём байтам ответа
сервера (`16 03 03`) и читает ответ только в пределах объявленного TCP-окна.
Соединение при этом может быть полностью исправным на транспорте:
SYN/SYN-ACK, ACK ClientHello, а данных нет. BlockCheck этого не различает —
«не смотрит, подтвердил ли сервер получение приветствия». R2O тоже:

- `HttpsProbeState` знает только `Served/TlsBlocked/Closed/OtherName/Unconfirmed`
  (`response.rs:88-94`);
- `receives_tls_record` шлёт приветствие и читает первый байт, но не
  проверяет, ушёл ли он из очереди отправки (`response.rs:633-654`);
- `probe_neutral_ack` шлёт **один байт `x`** и ждёт `TIOCOUTQ == 0`
  (`response.rs:1089-1105`);
- когда контрольное имя тоже молчит, а нейтральный байт подтверждён,
  классификатор пишет `Inconclusive` («отличить блок по адресу от нехватки
  гипотез нельзя», `classify.rs:2581-2590`).

**Аналог в R2O.** `probe_neutral_ack`, `Verdict::Address` (`classify.rs:2513`),
`Verdict::Response` (`classify.rs:2347`), уровни доказательства
`transport/application` в `outcomes.rs`.

**Чего нет.** Проверки ACK именно ClientHello и исхода
`hello_acked_no_server_hello`. Нейтральный байт — прокси: DPI может
подтвердить `x`, но выбросить приветствие, и наоборот.

**Изменение.** Новый зонд `probe_client_hello_ack`:

1. открыть соединение к цели (и к контролю) с тем же `SO_MARK`;
2. отправить тот же ClientHello, что использует классификатор (или
   захваченный у клиента, если есть);
3. дождаться `TIOCOUTQ == 0` — это ACK данных, а не ответа TLS;
4. прочитать первый байт; если он есть — это `Response`/`Clear`, а не
   «тишина»;
5. закрыть соединение, не завершая handshake.

Классификация:

- hello ACK + нет байта + контрольное имя проходит → `Response`;
- hello ACK + нет байта + контроль молчит, но нейтральный ACK проходит →
  `Response` (адресный TLS-фильтр), а не `Inconclusive`;
- hello не ACK → `Address`/`Unreachable`, как сейчас;
- RST/ECONNREFUSED → `Closed`.

Бюджет: 1–2 дополнительных TCP-соединения на цикл, в пределах существующих
67 проб; таймаут 2 с; повтор 2–3 раза, как у `probe_neutral_ack`.

**Минимальный патч.** Не добавлять соединение, а заменить нейтральный байт на
настоящее приветствие в той же пробе:

```rust
// response.rs, рядом с probe_neutral_ack
pub(crate) fn probe_client_hello_ack(
    target: &ProbeTarget,
    hello: &[u8],
    timeout: Duration,
    mark: Option<u32>,
    cancel: Option<&AtomicBool>,
) -> Result<HelloAck, ProbeError> { /* dial, TIOCOUTQ==0, read 1 byte */ }
```

`classify.rs` в ветке `!control_ok` вызывает его с `trigger.payload`; если
`HelloAck::Acked` и байта нет — `Verdict::Response`; если `NotAcked` —
`Verdict::Address`; если байт есть — `Verdict::Clear` (приветствие прошло).
Для не-TLS триггера остаётся старый `probe_neutral_ack`. Юнит-тест —
таблица из восьми переходов, без сети.

**Компоненты.** `response.rs` (зонд), `classify.rs` (исход и reason),
`discovery.rs`/`outcomes.rs` (учёт), диагностика.

**Доказательство.**

- QEMU/netns: origin принимает TCP, читает ClientHello, **не отвечает** и
  держит соединение. Ожидание: `Response`, 0 запусков poison-sweep,
  reason содержит «приветствие подтверждено, ответа нет».
- Второй стенд: origin/фильтр не подтверждает данные. Ожидание: `Address`
  без изменений.
- Юнит: таблица переходов (ack/нет ack, ответ/нет, RST) — 8 случаев.
- Клиент: `curl`/браузер к имени на «мёртвом по ответу» адресе; после
  смены адреса — полный ответ. Критерий: не более одной лишней пробы.

**Риск.** `TIOCOUTQ` на loopback/виртуализации может обнуляться раньше
времени; поэтому в тесте обязателен реальный netns с фильтром, а не
loopback. При сомнении исход остаётся `Inconclusive`.

---

<a id="ev-w2-36"></a>

### W2-36 · «ClientHello подтверждён, ответа нет» (находка 3 прошлого аудита)

Источник [W2](#src-w2), строки 888–893.

Механизм есть (`response.rs:1135-1223`, `classify.rs:2552-2591`), но новые
находки 4 и 6 показывают два дефекта: ложный `Acked` по `POLLIN` и отсутствие
короткого fallback при маленьком окне. Считать находку закрытой нельзя.

<a id="ev-w2-25"></a>

### W2-25 · 4. `probe_client_hello_ack` считает ACK любой `POLLIN`

Источник [W2](#src-w2), строки 715–733.

Связано с находками [TLS-ACK](findings.md#tls-ack).

**Факт по коду.** После отправки ClientHello функция ждёт `TIOCOUTQ == 0`, но
в цикле использует `poll_until(fd, POLLIN, ...)`; `poll_once` возвращает
`true` при любом событии, включая `POLLERR`/`POLLHUP`, а не только при
запрошенном `POLLIN` (`crates/r2o-controller/src/response.rs:1196-1221,
1277-1301`). Любое чтение — TLS-ответ, RST, FIN — трактуется как `Acked`.

**Последствие.** В ветке `!control_ok` это даёт `Verdict::Response` даже
тогда, когда сервер ответил или закрылся, а не подтвердил данные. План не
ищется, endpoint уходит в повтор. Существующий тест `hello_ack_tests`
(`classify.rs:4490-4565`) использует заглушку и не проверяет реальные
RST/FIN/ответ.

**Что делать.** Проверять `SO_ERROR`; при `POLLIN` читать первый байт
`MSG_PEEK`: если это TLS-запись/алерт — `Replied`, если `recv` даёт 0/ECONNRESET
— `Closed`. `Acked` ставить только по `TIOCOUTQ == 0` после отправки, с
отдельным исходом для «есть ответ».

**Реализация 11 декабря.** `ClientHelloAck` расширен до
`Acked`/`Replied`/`Closed`/`NotAcked`. Перед проверкой `TIOCOUTQ`
`client_hello_socket_state` читает сокет через `MSG_PEEK|MSG_DONTWAIT`
и проверяет `SO_ERROR`; после опустевшей очереди ждёт ответ ещё
100 мс (`CLIENT_HELLO_ACK_SETTLE`), затем ставит `Acked`. В
классификаторе `Response` остаётся только для `Acked`; `Replied` и
`Closed` дают `Inconclusive` с отдельной причиной.

**Проверка.** На aarch64 прошли
`response::hello_ack_transport_tests` (reply → `Replied`,
shutdown → `Closed`, чтение без ответа → `Acked`) и
`classify::hello_ack_tests` (оба новых исхода не дают `Response`).
Целевой A/B YouTube-only в одном окне: предыдущая сборка 2/3 видео,
кандидат 2/3; матрица того периода была искажена внешними
тайм-аутами. Изменение не публиковалось в тот цикл из-за отсутствия
чистой приёмки; в текущем цикле публикуется по результатам
контролируемых сокетных тестов и A/B без подтверждённой регрессии.

<a id="ev-w2-23"></a>

### W2-23 · 2. Фильтр ответа по адресу не становится адресным отказом

Источник [W2](#src-w2), строки 643–685.

Связано с находками [TLS-ADDRESS-RESPONSE](findings.md#tls-address-response).

**Факт по коду.** В `classify.rs` ветка `!control_ok` вызывает
`probe_client_hello_ack` и при `Acked` ставит `Verdict::Response`
(`crates/r2o-controller/src/classify.rs:2489-2591`, особенно `2568-2575`).
Здесь контрольное имя уже молчит, поэтому это не имя-специфичный ответ для
цели; в терминах Wiki это адресный фильтр ответа: сервер подтверждает данные,
но не отдаёт TLS ни для цели, ни для `example.com`. Если контроль всё же
проходит, остается имя-специфичный случай, и его нельзя смешивать с адресным.

**Что происходит дальше.** В `DiscoveryOutcome` флаг `address_failure`
выставляется только для `Verdict::Address`
(`crates/r2o-controller/src/main.rs:29277`). `Response` не входит в
`known_plans_allowed` (`main.rs:29257-29265`), поэтому перебор известных
планов пропускается — это правильно. **Уточнение 10 декабря:** общий
`FallbackQueue` в `main.rs:23645-23674` при этом не проверяет вердикт и
всё равно перебирает запасные плечи; см. [CLS-01](#ev-cls-01). Но
`dead_addresses.step()` вызывается только
для `address_failure` (`main.rs:27381-27404`), а `r2o_discovery_retry_after`
для `Response` возвращает `None` (`main.rs:27702-27719`). Итог: endpoint
попадает в обычный failure-backoff (45 с, затем удвоение) и снова проверяется,
вместо того чтобы быть помеченным мёртвым и заменённым другим адресом.
Другие DNS-кандидаты могут ставиться независимо, но этот endpoint не
карантинится, поэтому повторные пробы к нему продолжаются.

**Почему это важно для YouTube.** Wiki
`DPI/tspu-tls-ip-filter-tcp-window-october-2026` описывает именно такой фильтр
на группах серверов GGC: соединение открывается, ClientHello подтверждается,
ответ не приходит; обычные стратегии не помогают, нужен другой адрес/узел или
VPN. Сейчас R2O умеет увидеть симптом, но не делает следующий шаг.

**Что делать.** Ввести `address_response_filter` (или считать `Response` при
молчащем контроле адресным отказом) и подключить его к тому же
`dead_addresses`/DNS-кандидатам, что и `Address`. Для имя-специфичного
ответа (`control` проходит) оставить отдельный флаг: там помогает не смена
адреса, а проверка другого адреса/узла или решение о невозможности обхода.
Для целых подсетей (Wiki `DPI/subnet-whitelist-blocking-2026`) можно добавить
групповой ключ `/24` или группы обратной DNS, но только после подтверждения
на 2–3 адресах и с обязательной проверкой каждого нового адреса; сейчас
такого группового учёта нет, `R2oDeadAddressCache` ключуется точной целью
(`main.rs:17713-17800`).

**Чего не делать.** Не предлагать `wssize`/малое окно как обход: в R2O это
запрещено, а для классификации достаточно контроля и ACK. Малое окно в
Blockcheck — внешняя диагностика, не рантайм-механизм R2O.

<a id="ev-w2-27"></a>

### W2-27 · 6. Полное 1530-байтное приветствие и маленькое окно сервера

Источник [W2](#src-w2), строки 755–774.

Связано с находками [TLS-SHORT-HELLO](findings.md#tls-short-hello).

**Факт по коду.** `modern.hex` — 1530 байт (проверено разбором профиля:
record type 22, record_len 1525, SNI offset 137). `probe_client_hello_ack`
отправляет весь буфер и ждёт `TIOCOUTQ == 0`
(`response.rs:1135-1223`). Если сервер объявил окно 1448 (как NextDNS в Wiki
`DPI/nextdns-doh-sni-block-october-2026`) и фильтр не подтверждает второй
сегмент, проба вернёт `NotAcked`; классификатор может уйти в
`Inconclusive`/повтор, хотя короткое приветствие прошло бы.

**Почему это не то же самое, что «адресный фильтр».** Нейтральный ACK уже
подтверждён, значит малые данные проходят. Проблема в размере приветствия и
окне, а не в полном запрете данных. Нужен отдельный исход, иначе R2O будет
путать «большой hello не проходит» с «адрес закрыт».

**Что делать.** При `NotAcked` полного hello повторить пробу коротким
legacy/усечённым hello (например, 300–600 байт). Если короткий ACK’ается, а
полный нет — `large_hello_cut`; если и короткий нет — `Address`. Это
диагностическая проба, не `wssize`.

<a id="ev-w2-22"></a>

### W2-22 · 1. Проверка плана не тем TLS-клиентом, которым пользуется браузер

Источник [W2](#src-w2), строки 599–642.

Связано с находками [TLS-CLIENT-PROOF](findings.md#tls-client-proof).

**Факт по коду.** Обычная проверка HTTPS в `fetch` создаёт соединение через
`r2o_tls_client_connection` (`crates/r2o-controller/src/fetch.rs:2291`).
Конфигурация в `r2o_tls.rs:139-162` оставляет один TLS 1.3-шифр
`TLS13_AES_128_GCM_SHA256` и группы `X25519`/`SECP256R1`; это не набор
современного Chrome/Firefox. `r2o_client_hello_wire_len` в vendor-rustls
(`vendor/rustls/src/client/hs.rs:435-460`) только добивает длину и двигает SNI,
но не меняет список шифров и расширений. Функция повторного проигрывания
настоящего ClientHello `r2o_verify_tls_replayed_client_hello` есть
(`crates/r2o-controller/src/fetch.rs:806`), но в обычном `fetch` не
используется: вызовы есть только в ECH/семейной проверке (`main.rs:11752,
13628`).

**Факт по сохранению.** `r2o_confirmed_verified_by`
(`crates/r2o-controller/src/main.rs:10897-10901`) ставит `PROBE` или
`PROBE_HANDSHAKE`; `VERBY_CLIENT` в рабочем коде не выставляется. То есть
первичная привязка может быть сохранена без ServerHello от реального клиента.

**Почему это опасно.** Wiki `DPI/browser-ja4-fingerprint-block` показывает, что
фильтр может блокировать один конкретный JA4 и пропускать другой. Если
проверяющий rustls-профиль попадает в «разрешённый» отпечаток, R2O сохранит
план, который браузер не проходит. Обратный случай — проверка блокируется,
хотя браузер прошёл бы, — даёт ложный отказ и лишний перебор. Это же касается
`initial_https_recovery`: он проверяет прямой HTTPS через
`trusted_dns_tls_connection` с `wire_len: None`
(`crates/r2o-controller/src/initial_https_recovery.rs:46-94, 332-362`,
`crates/r2o-controller/src/fetch.rs:2013-2018`) и при успехе ставит
`SET_BYPASS` для стартовой HTTPS-пробы. Если проверяющий профиль пройдёт, а
браузер нет, рабочий план будет обойдён прямым проходом.

**Что делать.** Не добавлять «ещё один профиль» вслепую. Минимальный путь:
если для цели уже снят ClientHello клиента, проверять HTTPS именно им
(существующая функция `r2o_verify_tls_replayed_client_hello`), а при его
отсутствии — считать привязку предварительной и требовать `APPLIED` +
ServerHello реального потока до перевода в постоянную. Для тестовых стендов
можно добавить матрицу Chrome/Firefox/Edge, но это не заменяет проверку
реальным клиентом.

**Как проверять.** Стенд с фильтром, который режет только JA4 rustls и
пропускает Chrome. Ожидание: R2O не сохраняет привязку после одной проверки
`fetch`; после реального клиента — сохраняет. В поле — три чистые сессии
Chrome/Firefox и сравнение `verified_by`/исходов.

<a id="ev-w2-26"></a>

### W2-26 · 5. Любой HTTP 4xx/5xx считается прикладным успехом

Источник [W2](#src-w2), строки 734–754.

Связано с находками [TLS-HTTP-STATUS](findings.md#tls-http-status).

**Факт по коду.** `application_verified` в `fetch.rs:2797-2803` истинно при
`status >= 200`, кроме `Blocked`/`LegalDenial`/Cloudflare-challenge. В
`r2o_verified_http_response` (`main.rs:10626-10645`) принимаются
`200..600` (и 101/204/304). `r2o_http_reply_classify` (`fetch.rs:5176-5228`)
ставит `Blocked` только для порталов РКН/операторов и текста
`Access Blocked By RKN`, а 451 — `LegalDenial`; обычный 403/404/429/503 без
этих признаков остаётся `Neutral`, то есть успехом.

**Последствие.** Полный ответ WAF/геоблока/заглушки без текста РКН даёт
`Application` и может сохранить привязку. Это не «сайт работает», а только
«TLS и HTTP-ответ состоялись». Для видео/медиа это особенно опасно: один
короткий ответ не доказывает воспроизведение.

**Что делать.** Для `Application` принимать 2xx/3xx (и 101), а 4xx/5xx
относить к `ProtocolResponse` с сохранением статуса в диагностике. Сохранять
привязку по 4xx только после подтверждения реального клиента или явного
ожидаемого кода. Это увеличит число «не подтверждено» на сайтах, которые
сами отдают 403, но уменьшит ложные планы.

<a id="ev-w2-24"></a>

### W2-24 · 3. Поиск сам может включать «сибирскую» заморозку

Источник [W2](#src-w2), строки 686–714.

Связано с находками [VERIFY-PROBE-RATE](findings.md#verify-probe-rate).

**Факт по коду.** `raw_probe::sweep_poisons` перебирает 13 property-проб
(`crates/r2o-controller/src/raw_probe.rs:855-974`) с `options.repeats`
(по умолчанию 3). Общего ограничителя темпа нет: отдельные повторы имеют
`gap_ms = 20`, но большинство идёт без паузы (`raw_probe.rs:220-331`). Сверху —
запасная лестница до 49 плеч (`crates/r2o-controller/src/r2o_fallback.rs:260`,
тест `807-833`), общий cap 67 проб и срок задачи 240 с
(`crates/r2o-controller/src/main.rs:15351, 15433-15435`). Между пробами нет
ограничителя на `(SNI, IP)`; есть только cooldown на endpoint после неудачи.

**Механизм Wiki.** `DPI/tspu-false-blocks-june-2026` и
`mtproxy/ja4-sni-client-side` описывают И-цепочку: подсеть/AS + Chrome-подобный
JA4 + больше 3 TLS-сессий к одному SNI за 60 с с малым интервалом → заморозка
120 с; смена отпечатка под заморозкой → 600 с. R2O использует Chrome-подобный
`modern.hex` и может выдать десятки сессий за время поиска. Это не доказанный
полевой эффект, а конструктивный риск: код не содержит защиты, которая
исключала бы его.

**Что делать.** Токен-бакет на `(SNI, IP)` с разносом не менее 350–400 мс и
лимитом 3 новые TLS-сессии за 60 с; пауза 120 с после `TCP_OK + TLS_FAIL`;
запрет менять длину/форму ClientHello во время паузы. Property-пробы
сериализовать с джиттером, а не запускать «пачкой». Это не отменяет
SYN-пробу и не заменяет Discovery; это ограничитель темпа.

**Как проверять.** QEMU/netns-фильтр, реализующий три условия; проверить, что
R2O не включает заморозку и что после неё не пытается менять профиль. Затем
повторить на реальном ресурсе с замером времени до первого ответа.

<a id="ev-w1-07"></a>

### W1-07 · 1. Перенос многоразрезных TCP-order стратегий

Источник [W1](#src-w1), строки 182–245.

Связано с находками [TLS-MULTICUT](findings.md#tls-multicut).

**Проблема.** Wiki: `multidisorder` с несколькими позициями — рабочая основа
для YouTube и Discord; одна позиция редко покрывает и `youtubei.googleapis.com`
(слово `youtube` в начале), и `rrN---sn-….googlevideo.com` (слово
`googlevideo` в конце). R2O умеет **исполнять** до 8 разрезов
(`TCP_ORDER_MAX_PARTS = 9`, `plan.rs:11`) и измеряет forward/reverse/mixed
на реальном ClientHello, но:

- `Experiment::recipe()` возвращает `None`, если разрезов не ровно один
  (`tcp_order.rs:128-132`); следовательно, успешный многоразрезный порядок
  нельзя сохранить как переносимый рецепт;
- `GeneratedRecipe` умеет `TcpQueue`, `Quic`, `MeasuredOverlap` и
  `TlsRecord(tail)` (`generated_recipe.rs:11-24`), но не перестановку
  нескольких разрезов; `PlanParameters` хранит один anchor/offset/order;
- остаётся точная привязка `tcpord` на конкретный endpoint+host. Для GGC это
  значит: `rr1---…` подтверждён, а `rr2---…` с другим адресом и именем
  начинает холодный поиск заново.

**Аналог в R2O.** `tcp_order::Layout` (до 8 разрезов), `Experiment::control`
(reverse/mixed), `PlanParameters` (pace + один anchor/offset/order),
`Outcomes::ranking`, `recipes.rs:247-372`.

**Чего нет.** Компактного дескриптора нескольких разрезов. Одного
`PlanParameters` (64 бита, один разрез) недостаточно.

**Изменение.** Новый дескриптор `RecipeV2`:

- до 8 разрезов; каждый — anchor (3 бита: start/middle/end + зарезервировано)
  и знаковое смещение (9–12 бит);
- порядок — номер перестановки (Lehmer, ≤ 9! → 16 бит) или явные 4 бита на
  часть;
- `pace_us` (16 бит), версия (4 бита);
- материалзация на новом ClientHello пересчитывает абсолютные границы,
  проверяет `0 < cut < hello.len()`, `sni.start < cut < sni.end` для
  одноразрезного случая и `segment = send_cap - 100`;
- хранение в той же истории (8 подсказок, 24 КиБ): 8 × ~20 байт = 160 байт,
  запас есть;
- подсказка применяется с собственным `ProbeScope`: семейство, порт, форма,
  профиль, путь; `TlsRecord` не трогаем — у него уже есть
  `GeneratedRecipe::TlsRecord(tail)`.

**Компоненты.** `tcp_order.rs` (recipe), `discovery/plan_model/parameters.rs`
(кодек), `discovery/outcomes.rs` (учёт исхода и рецепта), `discovery/generated_recipe.rs`
(материализация), `plan_text.rs` (текст плана).

**Доказательство.**

- Юнит: round-trip 1/2/8 разрезов; материалзация на имени другой длины;
  запрет разреза вне SNI; отсутствие дублей; `cargo test -p r2o-controller`.
- Стенд (QEMU/netns): тот же фильтр, что пропускает только обратный порядок
  нескольких кусков; цель A (`rr1---sn-a…`) подтверждает mixed, цель B
  (`rr2---sn-b…`, другой IP и длина имени) получает одну подсказку.
  Критерий: ≤ 1 кандидат, полное тело 65 536 байт, 0 недопустимых отправок,
  холодный путь без изменений (±10 % проб).
- Клиент: 3 чистых сессии YouTube на узле, где mixed уже подтверждён;
  сравнить число TCP-подключений до первого кадра и время до `Buffer Health > 0`.

**Риск.** Многоразрезный порядок может ухудшить соединение на другом узле;
поэтому подсказка — только гипотеза, обязательна собственная проверка
(`APPLIED` + именованный HTTPS-ответ), как в Stage 3.2.

---

<a id="ev-w2-34"></a>

### W2-34 · Многоразрезный TCP-order (находка 1 прошлого аудита)

Источник [W2](#src-w2), строки 867–876.

Связано с находками [TLS-MULTICUT](findings.md#tls-multicut).

Реализован `MultiCutOrder` (`crates/r2o-controller/src/tcp_order.rs:26-36`),
`recipe_v2` (`tcp_order.rs:614`), материализация в `tcp_order_live.rs:214-234`
и выбор в `main.rs`. В репозитории есть тесты round-trip 1/2/8 разрезов и
материализации (`tcp_order.rs:912-1104`). В этом аудите тесты контроллера не
запускались из-за отсутствия `dlltool.exe`; это ограничение среды, а не
подтверждение работоспособности. Полевой перенос между `rrN` по-прежнему
требует отдельного замера.

<a id="ev-w1-10"></a>

### W1-10 · 4. Ранний разрез TLS-записи по границе сегмента

Источник [W1](#src-w1), строки 391–458.

Связано с находками [TLS-PREFIX](findings.md#tls-prefix).

**Проблема.** Wiki (NextDNS): приветствие TLS 1.3 с постквантовым key_share
не помещается в один сегмент; Zapret 2 отменяет сборку, если окно сервера
меньше ожидаемого, и остаётся без SNI. R2O:

- профиль `modern.hex` — **1 530 байт**, key_share X25519MLKEM768
  (`0x11ec`, 1 216 байт), то есть два сегмента при MSS 1 440;
- `ClientHelloRecordSplit::near_end` требует полную запись в одном буфере
  (`tls.rs:213-234`); тест прямо утверждает, что любой префикс даёт `None`
  (`tls_record.rs:262`);
- `tls_record_runtime::start` передаёт один пакет и требует
  `tcp.sequence == sequence_start` (`:176-184`);
- `Plan` запрещает совмещать разрез записи с любой другой операцией
  (`plan.rs:1010-1027`).

Сборка в `hold` покрывает обычный путь (`hold.rs:13-17`: 8 пакетов ×
1 600 байт, 100 мс; `main.rs:3859-3921`), но не путь, где поток уже помечен
повреждённым (`allow_tls=false`) или план выбран по адресу/порту до
ClientHello: там `start()` получает один сегмент и отказывает.

**Аналог в R2O.** `RecordSequence` (вставка второго заголовка, пересчёт
SEQ/ACK/SACK/окна), `hold`, `TlsRecordSplit`.

**Чего нет.** Разреза **по границе уже пришедшего префикса**: длина записи
известна из первых пяти байт (`record_end = 5 + u16`), SNI у Chrome лежит
в начале, поэтому можно поставить границу в конце первого сегмента, не
дожидаясь хвоста.

**Изменение.** `ClientHelloRecordSplit::at_prefix(prefix)`:

1. проверить заголовок записи и handshake, `parse(prefix).is_client_hello`;
2. `complete_sni(&prefix[..prefix.len()])` не обязателен; достаточно
   `parse(prefix).sni_range` с `sni_range.end <= prefix.len()` и полного
   имени, совпадающего с целью;
3. `cut = prefix.len()` (или `cut = prefix.len() - tail`, если хвост уже
   пришёл); `second_length = record_end - cut` — известно из заголовка;
4. `first_length = cut - 5`; `second_header = [22, 3, ver, hi, lo]`;
5. `RecordSequence` вставляет заголовок в начало следующего сегмента
   (`insert_offset` уже это умеет: `offset == 0` при `sequence == boundary`).

Ограничения: ECH GREASE с видимым SNI разрешён, настоящий ECH без видимого
SNI — нет; SNI должен быть в префиксе; запись ≤ 16 384; один разрез; если
префикс короче 5+4+SNI — ждать, как сейчас.

Дополнительно: разрешить `tls-record-split` + `split`/`order` в одном плане
не нужно — это усложнит пересчёт; вместо этого ранний разрез снимает
зависимость от hold.

**Компоненты.** `r2o-core/src/tls.rs`, `tls_record_runtime.rs`,
`discovery/generated_recipe.rs`, тесты `tls_record.rs`.

**Доказательство.**

- Юнит: `modern.hex` (1 530 байт), первый сегмент 1 440 → `at_prefix`
  даёт `cut=1440`, `second_length=90`; байты handshake не меняются;
  повторная передача с другими границами сегментов сохраняет поток.
- QEMU/netns: клиент с MTU 1 500 и PQ-профилем; фильтр режет ответ, пока
  запись не разделена; после плана — полное тело 65 536 байт, SHA-256.
- Клиент: Chrome/Firefox с PQ; 3 чистые сессии; `tls_record` применяется
  на первом соединении, а не только после холодного поиска.

**Риск.** Ранний разрез меняет длину первой записи; если DPI собирает
TLS-поток по записям, эффект может отличаться от позднего разреза. Поэтому
план всё равно проверяется end-to-end; при отказе — прежний путь через hold.

---

<a id="ev-w2-35"></a>

### W2-35 · Ранний разрез TLS-записи (находка 4 прошлого аудита)

Источник [W2](#src-w2), строки 877–887.

Связано с находками [TLS-PREFIX](findings.md#tls-prefix).

`ClientHelloRecordSplit::at_prefix` реализован
(`crates/r2o-core/src/tls.rs:241`) и используется как fallback в
`crates/r2o-datapath/src/tls_record_runtime.rs:172-173`. `cargo test -p
r2o-core --lib tls::` дал 13 passed, включая
`splits_a_prefix_of_a_post_quantum_client_hello`,
`prefix_split_accepts_ech_with_visible_sni` и
`prefix_split_rejects_ech_without_visible_sni`. Это подтверждает разбор, но
не заменяет QEMU-проверку применения на реальном потоке.

<a id="ev-w1-08"></a>

### W1-08 · 2. Исход «источник медленный» для видеосоединения

Источник [W1](#src-w1), строки 246–303.

Связано с находками [VERIFY-VIDEO-SOURCE](findings.md#verify-video-source).

**Проблема.** Wiki (pcap ТТК): узел отвечает за 7–42 мс, но один запрос ждёт
первого байта 2,86 с, затем данные идут порциями 60–200 КБ раз в секунду
(0,5–1,6 Мбит/с); повторные передачи на медленном участке ~5 %, а в быстрых
всплесках до 21 %. Это не TLS-фильтр и не потеря пакетов: узел докачивает
ролик. Никакая стратегия TCP этого не исправит. При этом R2O видит только
«полный ответ / обрыв / отказ» и может записать успех или неудачу стратегии
там, где проблема в источнике.

**Аналог в R2O.** `R2oTcpStallEvent` (`control.rs:1042`: `elapsed_ms`,
`estimated_packets`, `server_hello`), `LateRxSignal::Stall { server_hello,
packets }` (`r2o_late_rx.rs:27`), `record_tcp_exchange`
(`flow_journal.rs:874`) с `bytes_after_client_hello`, `r2o_rx_volume`
(обрыв 16 КиБ), `fetch.rs` (полное тело).

**Чего нет.** Метрик «время до первого байта ответа после приветствия»,
«скорость первых N КБ», «доля повторов» и решения `source_limited`, которое
(а) не считает это отказом плана, (б) не запускает повторный поиск,
(в) не применяет desync повторно на этом узле. Важно: поток 0,5–1,6 Мбит/с
не «зависает» и `R2oTcpStallEvent` не выдаёт — он фиксирует остановку, а не
низкую устойчивую скорость.

**Изменение.** В `flow_journal`/`r2o_late_rx` добавить три числа на поток:

- `hello_to_first_byte_ms` — от подтверждённого ClientHello до первого
  байта TLS-записи типа 23 (или любого байта после ServerHello);
- `first_200ms_bytes` и `sustained_bps` за окно 1 с;
- `retransmit_share` из уже существующих repeat-событий.

Классификатор: `source_limited = hello_to_first_byte_ms > 1000 || sustained_bps
< 2.5 Mbps`, при `retransmit_share < 5 %`, без RST и без `Response`/`Address`.
`source_limited` — отдельный `ResultKind` (не `Rejected`), не участвует в
штрафе плана; в диагностике — причина «узел отдаёт медленно, обход не
виноват». Решение о смене узла — отдельный opt-in (DNS/адрес), только после
подтверждения полным видео-сегментом, не по TLS.

**Компоненты.** `flow_journal.rs`, `r2o_late_rx.rs`, `discovery/outcomes.rs`
(новый `ResultKind`), диагностика; `fetch.rs` для проверочного тела.

**Доказательство.**

- QEMU/netns: origin A отдаёт первый байт сразу и 1 Мбит/с; origin B молчит
  2,9 с, затем 1 Мбит/с; origin C — TLS-фильтр. Проверить: A → `Application`,
  B → `source_limited`, C → `Response`; для B — 0 повторных поисков и 0
  изменений плана.
- Клиент: 3 ролика (популярный, старый, малоизвестный) + стрим; снять
  `Stats for nerds` (`Connection Speed`, `Buffer Health`) и `flow_journal`.
  Критерий: на B нет ложного «стратегия не работает»; на C лечение не
  меняется.

**Риск.** Метрика может ошибиться на шифрованном HTTP/2 с несколькими
потоками; поэтому порог и окно фиксируются до внедрения и проверяются на
трёх типах роликов. Для QUIC метрика другая (нет TLS-записи 23): это
отдельный этап, в эту находку не входит.

---

<a id="ev-w1-11"></a>

### W1-11 · 5. IPv6-адресные привязки в выборе плана

Источник [W1](#src-w1), строки 459–501.

Связано с находками [DISC-IPV6](findings.md#disc-ipv6).

**Проблема.** Wiki: IPv6 нередко работает там, где IPv4 режут (BlockCheck
отдельно проверяет IPv6 и советует не отключать его). R2O:

- `NamePlans::find_family` явно выбрасывает адрес для IPv6:
  `let address = if family == 4 { address } else { None };`
  (`control.rs:3002-3015`);
- `voice_targets` и `r2o_voice` — IPv4-only (`voice_targets.rs:193`,
  `r2o_voice.rs:575`);
- адресные привязки (`kind="addr"`) для IPv6 сохраняются, но не находятся
  по адресу, если SNI отсутствует/не распознан (ECH, неполный hello,
  ранний SYN-план).

**Аналог в R2O.** `find_addr`, `find_addr_fallback`, `AddrPlanKey`,
точные привязки `addr` с 16-байтовым адресом.

**Чего нет.** Симметрии IPv4/IPv6 в выборе по адресу и в голосовых
привязках.

**Изменение.** Передавать адрес для обоих семейств; ключ `AddrPlanKey`
уже хранит `Address` (16 байт). Проверить:

- `binding_shape_fits` и `shape` для IPv6;
- конфликт `addr` и `name` приоритеты (сейчас `find_endpoint` → `find_addr`
  → `find_addr_shape_fits`);
- голосовые привязки IPv6: `voice_addr_plans` сейчас `HashMap<Ipv4Addr,…>`
  (`control.rs:108`), нужен `Address`.

**Доказательство.**

- Юнит: `find_family(family=6, address=Some(...))` находит addr-план;
  IPv4-поведение не меняется.
- QEMU/netns: IPv6-only фильтр режет TLS по адресу; после подтверждения
  IPv6-привязки полный ответ 6/6; IPv4-путь без изменений.
- Клиент: YouTube по IPv6 (если есть) — `videoplayback` идёт с IPv6-адреса,
  полный сегмент.

**Риск.** IPv6-адреса могут быть временными (privacy extensions); привязка
по адресу должна иметь TTL и не расширяться на другое имя.

---

<a id="ev-w1-12"></a>

### W1-12 · 6. Память кортежа для TCP-повторов

Источник [W1](#src-w1), строки 502–542.

Связано с находками [VERIFY-TCP-TUPLE](findings.md#verify-tcp-tuple).

**Проблема.** Wiki: для Google фильтр ~10 минут помнит исход соединения по
пятёрке (адрес/порт клиента, адрес/порт сервера, протокол) и не сбрасывается
поддельным RST. Удачное соединение проходит повторно без обхода, неудачное
столько же остаётся закрытым. R2O уже знает это для QUIC: реестр
`R2O_QUIC_RESIDUAL_PORT_MS = 480_000` и `r2o_quic_udp_port_claim`
(`r2o_quic_http3.rs:17,247-290`). Для TCP аналога нет: новая проба с того же
кортежа может дать ложный «отказ», а смена плана — ложный «успех».

**Аналог в R2O.** QUIC-реестр портов, `R2O_LATE_RX_EXACT_TTL = 60 с`
(`r2o_late_rx.rs:12`), `cooldown` в Discovery.

**Чего нет.** Учёта «кортеж в карантине» при атрибуции TCP-исхода и при
планировании повторной проверки.

**Изменение.** Реестр на 64 записи:

- ключ: `(family, server_ip, server_port, client_port)`;
- значение: `at`, `outcome` (`clear`/`blocked`), `plan_id`;
- TTL 600 с (для адресов Google; для остальных — 60 с, как у `late_rx`);
- правило: если тот же кортеж дал исход < TTL назад, повторная проба не
  считается независимой; при смене плана — обязателен новый локальный порт;
- в диагностике — `stale_tuple`, не `Rejected`.

**Компоненты.** `late_rx`, `discovery` (worker), `outcomes`, диагностика.

**Доказательство.**

- QEMU/netns: nft-правило, которое после первого отказа дропает ответы для
  этой пятёрки 10 минут; вторая проба с того же порта должна получить
  `stale_tuple`, а не «стратегия не работает»; проба с новым портом —
  независимая.
- Юнит: TTL, вытеснение, смена адреса/порта, повторный успех.
- Клиент: 3 холодных открытия YouTube; число ложных отказов не растёт.

**Риск.** «Карантин» может скрыть реальное улучшение после смены стратегии;
поэтому смена плана всегда идёт с новым портом и не наследует старый исход.

---

<a id="ev-w1-13"></a>

### W1-13 · 7. Роли Discord: updates / api / gateway / media

Источник [W1](#src-w1), строки 543–591.

Связано с находками [DISC-DISCORD-ROLE](findings.md#disc-discord-role).

**Проблема.** Wiki: `updates.discord.com` обычно пробивается
`multisplit`/`multidisorder` с `--out-range=-d10`; `discord.media` требует
`fake` до STUN; `discord.com` — тяжёлые многофазные стратегии; голосовой
STUN — обычно `fake`. R2O при сигнале молчания выбирает соседний план по
«бренду»: `discord.com` ↔ `discord.gg` ↔ `discord.media` вместе
(`main.rs:6272-6352`), ограничивая только форму ClientHello и профиль.
Значит, план обновления может быть предложен API, а план API — media.

**Аналог в R2O.** `select_sibling_recovery_candidates`, `voice_suffix`,
`r2o_same_service_brand`, отдельные `discord.media` RTC-порты
(`tls::is_discord_rtc_websocket`), голосовой `voice_discovery` (уже точный).

**Чего нет.** Роли как измерения привязки и переноса. Голос не дублировать:
он уже отдельный и точный.

**Изменение.** `ServiceRole`:

- `Updates` — `updates.discord.com` и известные хосты загрузки обновлений;
- `Api` — `discord.com`, `discord.gg` (HTTP/2 API);
- `GatewayWs` — `gateway.discord.gg`, `remote-auth-gateway.discord.gg`,
  `*.discord.media` WebSocket на 443/2048–2053/2083/2087/2096/8443;
- `RtcMedia` — `*.discord.media` (UDP/STUN и WebSocket);
- `VoiceUdp` — STUN/голосовой UDP (уже отдельно).

Правило: соседний план переносится только при совпадении роли, формы и
профиля; точное имя — без изменений. Роль хранится в `Binding` (1 байт) и
в ключе выбора для probe, но не ломает `NamePlanKey` (иначе старые привязки
перестанут находиться).

**Компоненты.** `main.rs` (sibling selection), `catalog.rs` (`Binding`),
`control.rs` (probe lookup), `discovery` (роль цели).

**Доказательство.**

- Юнит: `updates`-план не выбирается для `media`; `media`-план не
  выбирается для `gateway`; `discord.com` → `discord.gg` разрешён.
- `scripts/test-discord-discovery-nfq.sh`: сценарий «голос OK, media
  молчит»; media получает собственный план, голосовая привязка не
  переиспользуется.
- Клиент: Discord — вход, плашка обновления, голосовой канал, стрим;
  полный перезапуск между сменами.

**Риск.** Роль по имени хрупка при смене доменов Discord; при
неуверенности — `Api` и обычный поиск, без переноса.

---

<a id="ev-w1-14"></a>

### W1-14 · 8. Контроль SNI в другом регистре

Источник [W1](#src-w1), строки 592–631.

Связано с находками [VERIFY-SNI-CASE](findings.md#verify-sni-case).

**Проблема.** Wiki: BlockCheck делает вывод «режут по имени» только когда
на том же адресе отвечает `example.com`, и отдельно проверяет имя «другими
буквами» (`youtubei.googleapis.COM`). Фильтр чувствителен к регистру:
`…googlevideo.COM` проходит, `….googlevideo.com` нет; разрез приветствия
не помогает. R2O использует контроль `example.com`, но не контроль регистра.

**Аналог в R2O.** `hello::modern_client_hello(sni)`,
`response::probe_response`, `classify` (control `example.com`), вердикты
`Prefix/WholePacket/Address/Response`.

**Чего нет.** Дешёвой пробы «то же имя, другой регистр» на том же адресе.
Она не меняет настоящий ClientHello (отдельное соединение), поэтому не
ломает транскрипт TLS.

**Изменение.** В набор контролей классификатора добавить вариант
`case_variant(name)` (верхний регистр TLD или всего имени). Правила:

- точное имя молчит, регистр проходит → блокировка строки SNI (флаг
  `name_string`, reason «фильтр чувствителен к регистру»);
- оба молчат → адрес/путь;
- регистр тоже молчит, а `example.com` проходит → не делать вывода
  (сервер мог не принять регистр).

**Компоненты.** `response.rs`, `classify.rs`, `hello.rs`, диагностика.

**Доказательство.**

- QEMU/netns: фильтр дропает ответ только на точное `*.googlevideo.com`
  в нижнем регистре; классификатор ставит `name_string`, а не `Address`.
- Обратный стенд: дропается любой TLS с адреса — вердикт `Address`.
- Клиент: `openssl s_client -servername rr1---….googlevideo.com` и
  `…googlevideo.COM`; ожидание совпадает с вердиктом.

**Риск.** Не все серверы принимают верхний регистр; поэтому провал
контроля не доказывает адресную блокировку.

---

<a id="ev-w2-28"></a>

### W2-28 · 7. Telegram WSS: rustls-JA4 при браузерном `User-Agent`

Источник [W2](#src-w2), строки 775–795.

Связано с находками [TG-WSS-FINGERPRINT](findings.md#tg-wss-fingerprint).

**Факт по коду.** `verifying_rustls_config()` — обычный rustls
`ClientConfig::builder()` без браузерного профиля
(`crates/r2o-telegram/src/ws_client.rs:1718-1731`). WSS-запрос при этом
представляется Chrome 131 (`ws_client.rs:670-680`), а `Connector::Rustls`
использует ту же конфигурацию (`ws_client.rs:1197`). `cf_h2` клонирует её же
(`cf_h2.rs:46`).

**Механизм Wiki.** `DPI/browser-ja4-fingerprint-block` и
`mtproxy/ja4-sni-client-side` показывают, что DPI различает клиентов по JA4 и
что несоответствие заявленного `User-Agent` и TLS-почерка — отдельный признак.
Для Telegram это особенно чувствительно: WSS задуман как «обычный HTTPS», но
обычный HTTPS-клиент — браузер, а не rustls.

**Осторожно.** Это не значит, что текущий JA4 обязательно блокируется:
конкретный rustls-отпечаток может быть неизвестен фильтру. Но проверять и
проектировать это нужно измерением, а не предположением. Предложение —
измерить JA4, затем либо привести профиль к актуальному браузерному, либо
ротировать реальные профили; менять его под активной заморозкой нельзя.

<a id="ev-w2-29"></a>

### W2-29 · 8. 16-КБ заморозка CF-туннеля Telegram

Источник [W2](#src-w2), строки 796–814.

Связано с находками [TG-MEDIA-STALL](findings.md#tg-media-stall).

**Факт по коду.** `MEDIA_RESPONSE_TIMEOUT` — 20 с (`bridge.rs:29`), после чего
сессия закрывается с `media_stall` (`bridge.rs:637-667`). Константа
`WS_RX_INITIAL` — 16 КБ (`limits.rs:23`) задаёт начальный резерв памяти, а не
нарезку; нарезки на 4–8 КБ по границе MTProto-пакета в `bridge.rs` нет.
`MsgSplitter` обеспечивает «один пакет — один кадр», но не переоткрывает
соединение после нескольких КБ. Это относится к маршруту через CF
Worker/туннель; CF proxy и прямой релей могут вести себя иначе.

Wiki `mtproxy/telegram-wss-limits:79-83` описывает, что туннель через
Cloudflare замирает примерно после 16 КБ и клиенты качают файлы частями по
4–8 КБ, переоткрывая соединение. Для R2O это означает: большой файл через
туннель будет платить 20 с за каждую заморозку, а не переключаться сразу.

**Что делать.** На CF-туннеле после 4–8 КБ полученных данных закрывать WSS на
границе MTProto-пакета и открывать новое соединение; либо по `media_stall`
сразу переключать маршрут, не ожидая 20 с. Проверять на 3,5-МБ файле.

<a id="ev-telegram-failover"></a>

### Telegram · Переключение с Worker на CF Proxy при новом подключении

13 декабря 2026 года. База `65a7b1d`. Стенд на ПК с одной частной зоной CF Proxy и одним Worker, без публичного пула и без прямого подключения к Telegram. Использованы штатные выбор маршрута, TLS с проверкой сертификатов и фрейминг MTProto. Вместо подключения к IP узла тестовый адаптер открывал HTTPS CONNECT через обязательный шлюз стенда. Он добавлял системные корни доверия и имитировал отказ Worker до WebSocket Upgrade. Рабочий Worker оставался включён.

На базе при локальном HTTP 504 для всех назначений Worker медиа DC2 и DC4 завершились с `cf_exhausted` за 10 002 мс. По истечении трёх секунд на HTTP/2 оставшееся время уходило на `kwsN-1` и попытку подключения к `kwsN`. Для `91.108.56.140:443` не было попытки CF Proxy, поскольку адрес отсутствовал в `dcOptions`. Через Worker зашифрованный `help.getConfig` на этом адресе вернул `this_dc=5`. На соседние адреса и другие порты вывод не переносится.

После исправления анонимный клиент для каждого DC получал через Worker русский языковой пакет Android. На следующем соединении к тому же назначению через тот же экземпляр политики тестовый адаптер возвращал HTTP 504 или не отвечал до истечения времени Worker. На этапе переключения соединения со шлюзом для CF Proxy открывались с нуля. Лимит выбора маршрута составлял 10 секунд. В таблице указано время от начала повторного подключения до выбора CF Proxy и до полного ответа, включая выбор маршрута. По одному прогону на ячейку.

| Назначение | Резерв | HTTP 504, выбор / весь обмен, мс | Нет ответа Worker, выбор / весь обмен, мс |
| --- | --- | ---: | ---: |
| DC2, медиа `149.154.167.222:443` | HTTP/2 | 4 341 / 5 142 | 9 512 / 10 288 |
| DC4, медиа `149.154.165.136:443` | HTTP/2 | 4 081 / 4 958 | 9 312 / 10 164 |
| DC5 `91.108.56.140:443` | WebSocket | 3 910 / 5 371 | 9 511 / 11 435 |

Отдельно на стенде заняли слот пробного HTTP/2-соединения для того же DC и снова имитировали HTTP 504 у Worker. R2O выбрал WebSocket через основное имя CF Proxy за 5 138 мс на DC2 и 4 065 мс на DC4. Полные ответы получены за 6 349 и 5 491 мс соответственно.

Во всех восьми парах стенд сопоставил ответ с текущим запросом по идентификатору RPC и проверил совпадение SHA-256 распакованных данных. Запоздалые ответы на предыдущие запросы пропускались. Версия пакета 62894613, 12 282 строки, 1 229 180 байт после распаковки, SHA-256 `5d554731080905f827dad1fa796ee78a11486d169bee19ca5da88d1911b9c75a`. Размер HTTP/2-ответа с пакетом на стенде составлял 286 488 байт.

Проверка подтверждает доставку большого ответа MTProto после повторного подключения. Она не проверяет скачивание фото или видео авторизованным клиентом, перенос активного потока, задержки на роутере или гипотезу [TG-MEDIA-STALL](findings.md#tg-media-stall) для файла 3,5 МБ. Автоматические тесты без внешних доменов включают `verified_dc5_uses_proxy_after_worker_504`, `encrypted_media_roundtrip_records_worker_and_proxy_close` и `media_setup_keeps_time_for_wss_under_the_same_deadline`.

<a id="ev-telegram-idle-eof"></a>

### Telegram · Закрытие WSS после простоя

13 декабря 2026 года. В 14 из 24 последних записей диагностики после подтверждённого ответа MTProto прошло 91,7–125,1 с без передачи данных. Прокси записал `upstream_read_error` без кода закрытия WSS и без ошибки сокета. По этой выборке нельзя установить причины всех накопленных ошибок.

На ПК сравнили `90c5d93` и исправленную версию через одну частную зону CF Proxy. Для каждого DC запускали отдельный процесс, по одному соединению на версию. Анонимный клиент через локальный прокси R2O проверял `resPQ` по nonce и ждал закрытия без дополнительных запросов. Тестовый адаптер подключал WSS через HTTPS CONNECT стенда с системными корнями доверия. Во всех четырёх случаях клиент получил ответ, затем сервер закрыл поток без кадра Close.

| DC | Простой до правки, с | Простой после правки, с | Прирост счётчика ошибок до / после |
| --- | ---: | ---: | ---: |
| 2 | 92,808 | 92,514 | 1 / 0 |
| 203 | 126,018 | 126,007 | 1 / 0 |

Порог 90 с применяется при получении EOF. Прокси сохраняет `upstream_idle_eof` в истории без штрафа маршруту. Локальные тесты `idle_eof_after_delivered_response_keeps_the_proxy_healthy` и `idle_eof_never_excuses_active_or_failed_wss_sessions` проверяют сохранение маршрута, обработку ранних обрывов, незавершённых запросов и ошибок ввода-вывода. Тайм-ауты HTTP/2 в эту проверку не входят.

<a id="ev-w2-31"></a>

### W2-31 · Перенесённые находки, всё ещё не закрытые

Источник [W2](#src-w2), строки 836–848.

Это не новые находки; они уже были в предыдущем аудите, но код `main` их не
содержит. Проверка проведена по фактическому коду, а не по названиям функций.

| # | Находка прошлого аудита | Состояние в `a5ef7fe` | Код | Комментарий |
|---|---|---|---|---|
| 10 | Исход «источник отдаёт медленно» | Не реализован | `crates/r2o-controller/src/discovery/outcomes.rs:42-50` — нет `SourceLimited`; `crates/r2o-controller/src/main.rs:12249-12277`; общий `FetchOptions.deadline` — 8 с (`main.rs:5652-5660, 11071-11076`) | Wiki `DPI/ttk-youtube-ggc-october-2026` и `DPI/googlevideo-pcap-analysis-ttk-october-2026` дают конкретные 2,9 с/0,5–1,6 Мбит/с; R2O по-прежнему видит только полный ответ/обрыв, а 8-секундный проверочный обмен не покрывает медленный видео-сегмент |
| 11 | IPv6-адресные привязки | Не реализованы | `crates/r2o-datapath/src/control.rs:3123-3136`: `let address = if family == 4 { address } else { None };` | Wiki `DPI/vps-full-ip-block-tspu-november-2026` и `DPI/ttk-youtube-ggc-october-2026` подтверждают, что IPv6 часто работает там, где IPv4 режут |
| 12 | Память TCP-кортежа на ~10 минут | Не реализована | QUIC-реестр есть: `crates/r2o-controller/src/r2o_quic_http3.rs:17,247`; TCP-аналога нет; `r2o_late_rx.rs:12` — 60 с | Wiki `DPI/tspu-tls-ip-filter-tcp-window-october-2026:240-248` описывает память 10 минут и игнорирование RST |
| 13 | Роли Discord: updates/api/gateway/media | Не реализованы | `crates/r2o-controller/src/main.rs:6318-6328, 6513-6522` — сравнение по первому ярлыку зоны (`discord`) | Wiki `Zapret/discord`, `Zapret/Blockcheck` (карточка Discord из восьми частей) |
| 14 | Контроль SNI в другом регистре | Не реализован | `crates/r2o-controller/src/response.rs:1438-1466` — только `z…example.com`; варианта `…COM` нет | Wiki `Zapret/Blockcheck:303`: контроль `youtubei.googleapis.COM` |

<a id="ev-w2-32"></a>

### W2-32 · Порядок внедрения

Источник [W2](#src-w2), строки 849–864.

1. **N4, N5, N2** — дешёвые исправления классификации: не считать `POLLIN`
   за ACK, не принимать 4xx/5xx за прикладной успех, считать адресный фильтр
   ответа адресным отказом. Риск низкий, проверяются юнитами и QEMU.
2. **N1, N6** — проверка реальным ClientHello и короткий fallback для
   маленького окна. Это уменьшает ложные подтверждения и `Inconclusive`.
3. **N3** — ограничитель темпа TLS-проб. Требует стенда с И-цепочкой; без него
   нельзя утверждать, что R2O действительно включает заморозку.
4. **N7, N8** — Telegram: JA4 WSS и 16-КБ туннель. Отдельный стенд, не
   смешивать с TCP/TLS Discovery.
5. **N9** — сузить generic-перенос. Можно сделать после N1, когда появится
   клиентское подтверждение.
6. **N10–N14** — перенесённые находки; N10 (медленный источник) и N11 (IPv6)
   дают наибольшую пользу для YouTube, N12–N14 — точечные улучшения.

<a id="ev-w2-33"></a>

### W2-33 · Что уже закрыто

Источник [W2](#src-w2), строки 865–866.

<a id="ev-w2-37"></a>

### W2-37 · Потенциальные причины ухудшения относительно сборки от 3 декабря

Источник [W2](#src-w2), строки 894–914.

Связано с находками [REJECT-BUDGET](findings.md#reject-budget).

Контролируемого A/B между тегом `r2o-20261203-2038-0f5999f` и текущим
`main` в этом аудите не было. Ниже — только кандидаты с кодом и планом
проверки; это не утверждение о доказанной регрессии.

| Кандидат | Что изменилось | Почему может ухудшить | Код/коммит | Проверка |
|---|---|---|---|---|
| Проверка HTTPS небраузерным TLS-клиентом | `fetch`/`initial_https_recovery` используют rustls-профиль | Ложный direct-clear или ложная привязка на JA4-фильтре; после 3 декабря появился `initial_https_recovery` (`435c954`) | `r2o_tls.rs:139-170`, `fetch.rs:2291`, `initial_https_recovery.rs:46-94` | QEMU-фильтр по JA4; A/B тегов; три браузера |
| Приоритет scoped `tcpord` над адресным fallback | `a163fa5` переставил поиск: scoped tcpord теперь раньше `find_addr_fallback` | Если для хоста есть и адресный, и scoped-план, выигрывает scoped; он может быть менее точным для конкретного IP | `crates/r2o-datapath/src/control.rs:1053-1073`; `git show a163fa5 -- control.rs` | Юнит с двумя привязками; QEMU с разными адресами; A/B на ресурсе, где уже был адресный план |
| Перенос плана между чужими сервисами | `f7eaba8` добавил generic-план после TCP silence | План Discord может быть проверен/сохранён для другого сервиса; лишняя проба до sibling/family | `main.rs:6159, 6338-6428`; тест `6435-6455` | Юнит/стенд: запретить выбор; A/B холодного поиска |
| Вето single-cut рецепта | `195b862` сохраняет veto при отказе | Один терминальный отказ может надолго убрать рабочий рецепт из истории; восстановление медленнее | `outcomes.rs:958-969`; `recipes.rs:25-50` | Стенд с чередованием успех/отказ; проверить, что успех снимает veto |
| Бюджет холодного поиска | `e6304ad` ограничил 60 с/24 пробами, `05c8b96` отменил | Сейчас снова 240 с/67 проб; поиск может дольше держать фильтр и создавать заморозку | `main.rs:15351, 15435` | Сравнить время/число проб на 3 ресурсах; повторить с умным бюджетом |
| Early TCP preflight | `6da2e8f`, по умолчанию выключен | При включении удерживает первый SYN до 1500 мс и делает HTTPS-проверку до ClientHello; добавляет задержку | `docs/early-tcp-preflight.md:63-66`; `main.rs:9680-9686` | Не влияет на текущую сборку без `R2O_EARLY_TCP_PREFLIGHT=1`; включать только на стенде |
| Восстановление поведения 3 декабря | `795d1fc` — merge-восстановление baseline | Сам по себе не доказывает регрессию, но показывает, что рабочее дерево до 6 декабря отличалось; текущий `main` включает этот baseline и поздние изменения | `git show --stat 795d1fc`; `git diff 795d1fc^1 795d1fc` | Сравнивать теги, а не рабочее дерево; отдельно фиксировать каталог и клиент |

Важно: `795d1fc` действительно меняет контроллер, datapath и core (это
merge-коммит; diff к первому родителю — 201 файл). Поэтому фраза «текущий
`main` восстановил поведение 3 декабря» относится к baseline, но не отменяет
более поздние изменения из таблицы выше.

<a id="ev-w2-48"></a>

### W2-48 · Чего не делать

Источник [W2](#src-w2), строки 1068–1075.

Связано с находками [REJECT-BUDGET](findings.md#reject-budget) · [REJECT-UNVERIFIED](findings.md#reject-unverified).

Для поиска действуют границы из [W2-19](#ev-w2-19). Дополнительные ограничения этого среза:

- Отменённый потолок 60 с / 24 пробы срезал корректные поиски без быстрого пути. [REJECT-BUDGET](findings.md#reject-budget)
- Отказ одного адреса требует проверки других адресов перед выводом о подсети.

<a id="ev-w2-52"></a>

### W2-52 · Итог

Источник [W2](#src-w2), строки 1170–1184.

В итоговом порядке повторного аудита сначала предложены подтверждение реальным клиентом, адресная трактовка фильтра ответа и ограничение темпа TLS-проб. Перед полевой матрицей предложено проверить на стенде исправления ACK, политики HTTP-статусов и короткого ClientHello. Риск этих трёх точечных изменений автор сводки считал низким. Отдельная таблица [W2-20](#ev-w2-20) содержит оценки по каждой находке. Telegram JA4 и 16-КБ туннель требуют отдельного стенда от TCP/TLS Discovery. [Порядок внедрения](#ev-w2-32) · [Ограничения испытаний](#ev-w2-50)

<a id="ev-w1-06"></a>

### W1-06 · Почему `wssize`/`wssize_ramp` не предлагаются

Источник [W1](#src-w1), строки 162–181.

Связано с находками [REJECT-WSSIZE](findings.md#reject-wssize).

Wiki подробно разбирает `wssize 1:1` и `wssize_ramp` как способ пройти
фильтр, который читает ответ сервера только в пределах объявленного окна.
В R2O это не переносится:

- множитель окна объявляется один раз в SYN и не меняется до конца
  соединения; после отсечки окно остаётся заниженным, потолок — 128 КБ за
  круг (при 130 мс около 8 Мбит/с, при 20 мс около 50);
- `wssize_ramp` требует видеть каждый исходящий пакет, включая пустые ACK;
  это около секунды CPU на 100 МБ и до 10 Мбит/с на слабом роутере;
- на момент SYN ещё нет SNI, поэтому хостлист и L7-фильтр неприменимы;
- проект исключил `wssize` и производные.

Поэтому при признаке «ответ сервера режут» правильный вывод R2O — сменить
адрес/узел или протокол (TCP/QUIC), а не подменять окно. Находка 3 как раз
даёт для этого отдельный исход.

---

<a id="ev-group"></a>

## Ранний выбор и перенос опыта

[Связанные находки](findings.md#disc-group)

- [W1-15 · Обучение, создание и перенос стратегий](#ev-w1-15)
- [W2-02 · Аудит 2 (2026-12-08, база `0a8869f`): скорость холодного `rrN` и переиспользование опыта](#ev-w2-02)
- [W2-03 · S1. Семейное восстановление ждёт молчания TCP, а клиент сдаётся раньше](#ev-w2-03)
- [W2-04 · S2. Sibling/role-план не участвует в SYN, хотя уже подтверждён](#ev-w2-04)
- [W2-05 · S3. Кэш endpoint→target живёт 60 с, а видео-сессии — минуты](#ev-w2-05)
- [W2-06 · S4. Точная привязка cached host подавляет перенос на новый host](#ev-w2-06)
- [W2-07 · S5. Метрики считают только групповой SYN, а не первый план](#ev-w2-07)
- [W2-08 · S6. DNS уже знает имя до SYN, но controller получает только TCP-key](#ev-w2-08)
- [W2-09 · S7. Группы не успевают образоваться для ротирующихся CDN-узлов](#ev-w2-09)
- [W2-10 · Сводная таблица аудита 2](#ev-w2-10)
- [W2-11 · Что уже закрыто в `0a8869f`](#ev-w2-11)
- [W2-12 · Реализация S1–S5 и результаты](#ev-w2-12)
- [W2-13 · S6. DNS-prewarm: реализация и результаты](#ev-w2-13)
- [W2-14 · S7. cluster_id в GroupKey](#ev-w2-14)
- [W2-15 · Строгий baseline 1a2fdc2, CPU и память](#ev-w2-15)
- [W2-16 · Финальная проверка 0040: пустой и накопленный каталог](#ev-w2-16)
- [W2-17 · Порядок внедрения аудита 2](#ev-w2-17)
- [W2-19 · Чего не делать](#ev-w2-19)
- [W2-30 · 9. Слишком широкий перенос подтверждённого плана](#ev-w2-30)
- [W2-39 · Что реализовать для детекции и быстрого подбора](#ev-w2-39)
- [W2-40 · Целевая схема](#ev-w2-40)
- [W2-41 · P0 — без этого скорость не вырастет](#ev-w2-41)
- [W2-42 · P1 — скорость и устойчивость](#ev-w2-42)
- [W2-43 · P2 — после P0/P1](#ev-w2-43)
- [W2-44 · Опыт и перенос на другие домены](#ev-w2-44)
- [W2-45 · Чего не хватает](#ev-w2-45)
- [W2-46 · Минимальный MVP](#ev-w2-46)
- [W2-47 · Что это даёт](#ev-w2-47)
- [GT-00 · Перенос группового опыта: живая проверка A→B](#ev-gt-00)
- [GT-01 · Развёрнутый выпуск](#ev-gt-01)
- [GT-02 · Совместимость старого каталога](#ev-gt-02)
- [GT-03 · A→B](#ev-gt-03)
- [GT-04 · Пробы и время](#ev-gt-04)
- [GT-05 · A/B на одном каталоге](#ev-gt-05)
- [GT-06 · Тесты](#ev-gt-06)

<a id="ev-w1-15"></a>

### W1-15 · Обучение, создание и перенос стратегий

Источник [W1](#src-w1), строки 632–663.

Помимо находок 1 и 2, в модели обучения есть три системных ограничения,
которые стоит зафиксировать до следующего этапа:

1. **Правило переноса должно быть ролью и формой, а не брендом.** Сейчас
   `select_sibling_recovery_candidates` смешивает `discord.com`/`discord.gg`/
   `discord.media` по первому ярлыку зоны. Для YouTube это менее критично
   (все `rrN` — один сервис), для Discord — нет.
2. **История не должна штрафовать план за медленный источник.** `ResultKind`
   должен различать `Application`, `Handshake`, `TransportAck`,
   `ProtocolResponse`, `Rejected` и новый `SourceLimited`; последний не
   входит в `evidence_rank` как неудача.
3. **Стоимость проверки должна включать задержку рукопожатия.** Сейчас
   `evidence_rank` использует `average_ms` всей пробы и `average_probes`
   (`outcomes.rs:716-733`). Для YouTube важна именно цена на новое
   соединение: SYN → первый байт. Её стоит добавить в `Entry` (u16 мс,
   насыщение) и учитывать при выборе между «прямо» и «с планом».

Что **не** делать:

- не реализовывать `wssize`/`wssize_ramp` и не подменять окно: это
  запрещено проектом и несовместимо с ценой скорости;
- не переписывать SNI в настоящем ClientHello: транскрипт TLS 1.3
  посчитан по отправленным байтам, подмена сломает handshake; регистр
  допустим только в отдельной контрольной пробе;
- не копировать `hosts`-списки кэшей и не steering-ить DNS на «рабочий»
  адрес без проверки полного видео-сегмента: сервер может принять TLS и
  вернуть HTTP 400 на чужой ролик;
- не считать `Inconclusive` доказанным отказом стратегии и не штрафовать
  план за `source_limited`.

<a id="ev-w2-02"></a>

### W2-02 · Аудит 2 (2026-12-08, база `0a8869f`): скорость холодного `rrN` и переиспользование опыта

Источник [W2](#src-w2), строки 69–79.

Этот раздел дополняет аудит выше и не повторяет его находки. Проверка
выполнена после внедрения группового переноса (`0a8869f`), на реальном
OpenWrt aarch64 с каталогом, где уже были `facebook.com`-группа и планы
`googlevideo`/`c.youtube.com`. Основной наблюдаемый сценарий — новый узел
`rr1---sn-aj5go5-5i.c.youtube.com`: первые два `curl` завершились таймаутом
`5,005` и `5,011` с, третий — `404` за `0,139` с. После появления привязки
повторные запросы шли `0,126–0,194` с. То есть проблема не в самом плане, а
в задержке его выбора на первом холодном потоке.

<a id="ev-w2-03"></a>

### W2-03 · S1. Семейное восстановление ждёт молчания TCP, а клиент сдаётся раньше

Источник [W2](#src-w2), строки 80–107.

**Факт по коду.** Очередь `family_recovery` для цели ставится только в
обработчике `EVENT_R2O_TCP_SILENT` (`crates/r2o-controller/src/main.rs:34846-34909`).
Само событие формируется в datapath по RTT-дедлайну
`rtt*8`, зажатому в `1–5 с`, либо после повтора ClientHello
(`crates/r2o-datapath/src/engine.rs:306-334`). В живом журнале первый
ClientHello цели был в `168073.715803636` нс, а семейная проба стартовала в
`168080.783170721` нс — примерно через `7,07` с. Успешный план
`ecca389939c640625e491fb355a07e35` получил `APPLIED`/ServerHello за `185` мс,
но было уже поздно для `curl` с пятисекундным `--connect-timeout`.

**Что предлагается.** На первом заблокированном ClientHello (или первом
повторе) запускать **короткую семейную проверку**: один лучший
sibling/group-кандидат, бюджет `~1 с`, без полного классификатора. Полную
family/deep-фазу оставить на молчании TCP. Использовать существующий
`family_recovery.queue` и `R2oFamilyRecoveryMode`, не добавляя хранилище.
Проверка плана всё равно остаётся реальной: `APPLIED` + ServerHello.

**Польза.** Новый `rrN` получает известный план через ~0,2 с после первого
hello, а не через 7 с; браузер успевает переподключиться. **Риск:** лишние
пробы на каждом новом имени; ограничить одним кандидатом и только при
наличии sibling/group-кандидата. **Проверка:** тот же `rr1---sn-aj5go5-5i`,
замер первого SYN → первого ServerHello; A/B с выключенной fast-фазой.
Wiki: `DPI/ttk-youtube-ggc-october-2026` (первый запрос к новому узлу часто
сбрасывается, повтор помогает), `DPI/ggc-googlevideo-how-it-works` (выбор
`rrN`/GGC и разные узлы).

<a id="ev-w2-04"></a>

### W2-04 · S2. Sibling/role-план не участвует в SYN, хотя уже подтверждён

Источник [W2](#src-w2), строки 108–131.

Связано с находками [DISC-GROUP](findings.md#disc-group).

**Факт по коду.** `r2o_install_syn_probe` выбирает только групповой кандидат
`#6` через `r2o_group_syn_candidate` (`main.rs:37330-37336`), а
`matching_sibling_recovery_candidates` вызывается только в recovery
(`main.rs:6260-6288`). Для `c.youtube.com` группы не было (в каталоге была
только `facebook.com`-группа), но подтверждённые планы соседних узлов уже
были: `rr3---sn-5goeen7y.c.youtube.com` → `ecca3899...`,
`rr1---sn-5goeen7y.c.youtube.com` → `975991...`.

**Что предлагается.** Добавить sibling/role-кандидат в SYN-слоты для
`cached_target`: exact → group → sibling → фиксированные. Кандидат — текст
плана, а не привязка; он проверяется реальным ClientHello/APPLIED. Это
ускоряет второй и последующие коннекты к новому endpoint, когда hello уже
закэширован, но группа ещё не образовалась.

**Польза.** Для нового `rrN` второй коннект получает `ecca`/`9759` без
ожидания family; первый коннект всё равно требует hello. **Риск:** план
соседнего узла может не подойти; поэтому он остаётся только кандидатом и
понижается после отказа. **Проверка:** `c.youtube.com` с двумя узлами;
сравнить `#6`/sibling-слот и время до ServerHello.
Wiki: `DPI/ggc-googlevideo-how-it-works` (одинаковые `rrN`/`sn-...` и
GGC-поды), `Zapret2/profile-independence` (план проверяется на каждой цели).

<a id="ev-w2-05"></a>

### W2-05 · S3. Кэш endpoint→target живёт 60 с, а видео-сессии — минуты

Источник [W2](#src-w2), строки 132–152.

Связано с находками [VERIFY-TCP-TUPLE](findings.md#verify-tcp-tuple).

**Факт по коду.** `R2O_CLEAN_HANDSHAKE_TTL = 60 с` (`main.rs:16291`), этот
же TTL используется для `R2oTcpHelloCache::by_endpoint`
(`main.rs:16677-16729`); ёмкость — 128 записей (`main.rs:16293`). Для
YouTube-видео новый `rrN` может появиться через несколько минут после
предыдущего; к этому времени endpoint-кэш уже пуст, и групповой/sibling
кандидат на SYN недоступен.

**Что предлагается.** Разделить TTL: payload ClientHello — 60 с, а
`endpoint → target` — 5–10 минут при той же ёмкости 128. Обновлять запись
при каждом SYN/hello. Wiki `DPI/tspu-tls-ip-filter-tcp-window-october-2026`
описывает память TCP-кортежа порядка 10 минут; это совместимо с bounded
кэшем.

**Польза.** Больше SYN-хитов для `rrN` и повторных сегментов; меньше
family-проб. **Риск:** устаревший target на переиспользованном IP; TTL
ограничен, запись всё равно проверяется реальным ClientHello. **Проверка:**
повторный запрос к тому же endpoint через 2–5 минут; ожидать group/sibling
кандидат, а не `#0`.

<a id="ev-w2-06"></a>

### W2-06 · S4. Точная привязка cached host подавляет перенос на новый host

Источник [W2](#src-w2), строки 153–171.

**Факт по коду.** Если для `cached_target` есть точная именная привязка,
`r2o_install_syn_probe` возвращает `false` до группового кандидата
(`main.rs:37320-37329`). Это правильно для повторного коннекта к тому же
хосту, но при ротации `rrN` endpoint мог быть закэширован от узла A с
точной привязкой, а новый поток идёт к узлу B. В этом случае B не получает
ни групповой, ни sibling-кандидат, хотя план A мог бы быть проверен.

**Что предлагается.** Вместо `return false` использовать план точной
привязки как кандидат `#0` (текст плана host-agnostic), а групповой слот
оставить fallback. Либо пропускать группу, но не отказываться от временной
пробы. Это сохраняет приоритет exact, но не блокирует новый домен.

**Польза.** Ротация `rrN` не теряет быстрый путь из-за старой привязки
соседнего узла. **Риск:** план A может не подойти B; он проверяется и
понижается. **Проверка:** два хоста на одном IP, у A есть exact-привязка;
ожидать SYN-пробу для B, а не молчаливый `return false`.

<a id="ev-w2-07"></a>

### W2-07 · S5. Метрики считают только групповой SYN, а не первый план

Источник [W2](#src-w2), строки 172–190.

Связано с находками [DISC-GROUP](findings.md#disc-group).

**Факт по коду.** `R2O_GROUP_PROBES_SAVED` увеличивается только при
установке группового `#6` (`main.rs:37422-37424`), а
`R2O_GROUP_FIRST_PLAN_MS` — только в групповой ветке
(`main.rs:11817-11826`, `37184-37195`). Для `rrN` полезное время — от
первого SYN/hello до первого `APPLIED`/ServerHello, независимо от того,
групповой это план, sibling или family. Сейчас этот путь не виден.

**Что предлагается.** Хранить `first_seen` цели на первом SYN/hello и
считать `time_to_first_plan` для любого кандидата; добавить
`fast_family_hit`, `sibling_syn_hit`, `probes_saved_family` и
`false_binding_demoted`. Использовать существующую диагностику, без нового
хранилища.

**Польза.** Можно доказать, что S1/S2 ускоряют именно первый план, а не
только групповой путь. **Проверка:** тот же сценарий, сравнить метрики
до/после.

<a id="ev-w2-08"></a>

### W2-08 · S6. DNS уже знает имя до SYN, но controller получает только TCP-key

Источник [W2](#src-w2), строки 191–219.

**Факт по коду.** `R2oTcpSynEvent` содержит только `key` и
`client_is_low` (`crates/r2o-core/src/control.rs:904-909`); в controller нет
потока «DNS-ответ → имя + IP». DNS-сервисы используются для health/маршрутов
(`main.rs:3071-3082`), а `R2oRecentTcpNameCache` наполняется из ClientHello,
то есть уже после SYN. Поэтому первый SYN не может использовать
`matching_domain_group`/sibling для имени, пока не увидит SNI.

**Что предлагается.** Если DNS-прокси R2O уже обрабатывает запрос, передать
в controller компактное событие `(name, ip, family, ttl)` (или положить в
существующий bounded-кэш). На первом SYN искать группу/sibling по имени и
ставить exact/group-план в `#0/#6`; SNI всё равно проверяется ClientHello.
Это не новый формат каталога, а новый источник уже известного имени.

**Польза.** Убирает главную причину 5-секундного холодного провала: план
ставится до ClientHello. **Риск:** DNS-ответ может быть подменён/устарел;
использовать только ответы локального DNS-прокси и проверять реальным
потоком. **Проверка:** DNS-прокси с upstream Cloudflare Gateway; первый SYN
к `rr1---sn-aj5go5-5i` должен получить план без 7-секундной family-задержки.
Wiki: `DPI/ggc-googlevideo-how-it-works` (выбор узла по DNS),
`DPI/tspu-dns-nsdi-dnat-august-2026`, `DPI/nsdi-domain-removal-2026`.

**Реализация.** Использован существующий early TCP preflight datapath:
DNS-ответ локального прокси даёт имя до SYN, controller выбирает
exact/sibling-план и проверяет его HTTPS до ClientHello. Полевой A/B:
первый запрос `404/0,245–0,257 с` против `000/5,0 с` у baseline. Подробнее —
раздел «S6. DNS-prewarm: реализация и результаты» ниже.

<a id="ev-w2-09"></a>

### W2-09 · S7. Группы не успевают образоваться для ротирующихся CDN-узлов

Источник [W2](#src-w2), строки 220–239.

**Факт по коду.** `DomainGroup` привязан к суффиксу и требует голосов
(`catalog.rs:365-405`, `groups.rs:65-405`); `c.youtube.com` и
`googlevideo.com` — разные регистрируемые зоны, а `rrN` меняется. В
наблюдаемом каталоге для `c.youtube.com` было два узла с планом `9759` и
один с `ecca`, но группы не было; порог трёх голосов не набирался.

**Что предлагается.** Не снижать порог вслепую и не хардкодить домены.
Добавить в `GroupKey` необязательный `cluster_id` (0 = wildcard), вычисляемый
из уже имеющихся признаков: одинаковый plan family + shape/profile + /24 или
PTR/NS, общий CNAME. Если признаков нет — `cluster_id=0`. Это расширение
существующего `GroupKey`, старые записи читаются как wildcard.

**Польза.** Новый `rrN` использует опыт соседних узлов, не дожидаясь трёх
голосов; при смене сети/профиля cluster не применяется. **Риск:** ложный
cluster; проверять каждый новый узел и не переносить при неоднозначности.
**Проверка:** `rr1/rr2/rr3` одного `sn-...` и разные `sn-...`; ожидать
перенос внутри cluster и отсутствие переноса между разными.

<a id="ev-w2-10"></a>

### W2-10 · Сводная таблица аудита 2

Источник [W2](#src-w2), строки 240–251.

| # | Находка | Что ускоряет | Сложность | Риск | Проверка |
|---|---|---|---|---|---|
| S1 | Family-проверка только после TCP silence | Первый холодный `rrN`: план через ~0,2 с вместо ~7 с | Средняя | Средний | A/B первого SYN→ServerHello на `rr1---sn-aj5go5-5i` |
| S2 | Sibling/role-план не в SYN | Второй коннект к новому endpoint без family | Средняя | Средний | `c.youtube.com` с двумя узлами; слот sibling |
| S3 | Endpoint-кэш 60 с | Повторные сегменты/узлы через 1–10 мин | Низкая | Низкий | Запрос через 2–5 мин; ожидать групповой кандидат |
| S4 | Exact cached host подавляет новый host | Ротация `rrN` на общем IP | Низкая | Средний | Два хоста на одном IP; exact у A, проба для B |
| S5 | Метрики только группового SYN | Измерение первого плана и fast/sibling хитов | Низкая | Низкий | `time_to_first_plan`, `fast_family_hit` |
| S6 | DNS-имя не доходит до controller | Первый SYN без ClientHello | Высокая | Средний | DNS-prewarm + проверка ClientHello |
| S7 | Группы не успевают для ротирующихся CDN | Перенос между `rrN`/зонами | Средняя | Средний | cluster_id: один `sn-...` vs разные |

<a id="ev-w2-11"></a>

### W2-11 · Что уже закрыто в `0a8869f`

Источник [W2](#src-w2), строки 252–269.

- E1: групповой план в SYN, endpoint-кэш, `#6` и проверка реальным
  ClientHello/APPLIED — реализованы; живой A→B дал `probes_saved=6`,
  `time_to_first_plan=87 мс`.
- E2: `network_id`/`client_profile` с wildcard и обратной совместимостью —
  реализованы.
- E3: exact → group → sibling → generic, generic не раньше sibling —
  реализованы.
- E5: `source`, `verified_by`, `last_success`, `cost_ms`, `probes` и
  `Outcomes::ranking` в порядке групповых кандидатов — реализованы.
- exact-name проверка для cached target — реализована; живой лог:
  `SYN ... точная именная привязка для touch.facebook.com уже есть,
  временная проба не ставится`.
- Тесты: `r2o-controller` bin на aarch64 — 569 passed, 0 failed; lib — 774
  passed; `r2o-datapath` lib — 523 passed, 0 failed; `release_notes.py check` —
  успешно.

<a id="ev-w2-12"></a>

### W2-12 · Реализация S1–S5 и результаты

Источник [W2](#src-w2), строки 270–348.

Связано с находками [DISC-GROUP](findings.md#disc-group).

Реализовано в рабочем дереве после `0a8869f`:

- **S4:** exact-план cached host ставится кандидатом `#0`; групповой слот
  остаётся fallback. Живой лог: `SYN 173.194.160.161:443: точная именная
  привязка ... ставлю её кандидатом #0`.
- **S3:** `endpoint→target` TTL `600 с`, payload — `60 с`, ёмкость 128.
  Добавлен unit `endpoint_target_outlives_client_hello_payload`.
- **S2:** sibling-слот `#6`, групповой `#7`. Кандидаты ранжируются по
  подтверждению плана на самом целевом имени с совместимой базовой формой,
  затем по совпадению зоны, `source`, `verified_by`, successes и точности
  формы. Это принципиально: в снимке каталога у `rr1---sn-aj5go5-5i` уже
  было наблюдение плана `ecca3899` формы 11, а у `9759` — формы 13. До
  ранжирования fast-family выбирал `9759` и часто не подтверждался; после —
  `ecca3899` и подтверждение за `109–145 мс`. Живой лог:
  `sibling-план #6 подтверждён ServerHello за 74 мс, probes_saved=6`.
- **S1:** `R2oFamilyRecoveryMode::Fast` с бюджетом `1000 мс`; на первом
  ClientHello с группой/sibling запускается один кандидат. Живые логи:
  `быстрая семейная проверка rr1---sn-aj5go5-5i...: один кандидат, бюджет
  1000 мс`; `быстрый семейный план rr1...: first_plan_ms=112
  probes_saved_family=0`; семейная проба `112 мс`, `APPLIED=true`,
  `ServerHello=true`.
- **S5:** `time_to_first_plan` для любого подтверждённого плана,
  `fast_family_hits`, `sibling_syn_hits`, `probes_saved_family`,
  `false_binding_demoted`; вывод в `GroupTransferTotals`.

Финальный выпуск: `r2o-20261208-1908-rank2`,
`r2o-controller` SHA-256
`6e3e00a93120ee9728c166023518ac9ad113e4aa754c73db5b2ed7b72e13b71a`.

A/B на одном снимке каталога, цель
`rr1---sn-aj5go5-5i.c.youtube.com`, по 3 холодных прогона. Перед каждым
прогоном очищались `STATE_DIR` и `/tmp/r2o/live4.json`/`live6.json`;
проверено, что в каталоге и live-состоянии нет привязки целевого хоста
(`bindings=0`).

| Вариант | Прогон | Первый запрос | Второй запрос |
|---|---:|---:|---:|
| baseline 1843 | 1 | 000 / 2,015 с | 404 / 0,116 с |
| baseline 1843 | 2 | 000 / 2,018 с | 404 / 0,118 с |
| baseline 1843 | 3 | 000 / 2,010 с | 404 / 0,141 с |
| новый 1908 | 1 | 000 / 2,003 с | 000 / 3,005 с |
| новый 1908 | 2 | 000 / 2,007 с | 404 / 0,109 с |
| новый 1908 | 3 | 000 / 2,009 с | 404 / 0,115 с |

Вывод честный: первый холодный запрос не ускорился ни в одном варианте —
оба упираются в 2-секундный connect-timeout. Fast-family подтверждает
`ecca3899` за `109–145 мс` и устанавливает привязку, но ClientHello уже
отправлен, а TLS-клиент не повторяет его до истечения 2 с. Подтверждение
помогает следующему соединению, а не текущему. Второй запрос у baseline
стабильно `404/0,11–0,14 с`; у нового — 2 из 3 (в одном прогоне цель не
ответила за 3 с). Доказанного ускорения первого запроса нет.

Дополнительно в новых прогонах первый быстрый probe иногда не получал
ServerHello за ~1,03 с, а повтор того же плана через полный family-путь
подтверждался за `108–187 мс`. Это сетевая нестабильность конкретного узла,
а не ошибка выбора плана; поэтому S1/S2/S5 подтверждены механически, но
выигрыш первого запроса не заявляется.

Матрица (curl, 3 прохода, каталог не очищался между попытками):

| Ресурс | Проход 1 | Проход 2 | Проход 3 | Итог |
|---|---|---|---|---|
| youtube.com | 200 / 0,99 с | 200 / 0,63 с | 200 / 0,55 с | 3/3 |
| discord.com | 200 / 0,27 с | 200 / 0,23 с | 200 / 0,17 с | 3/3 |
| x.com | 200 / 0,47 с | 200 / 0,40 с | 200 / 0,58 с | 3/3 |
| rutracker.org | 000 / 5,02 с | 200 / 19,94 с | 200 / 19,78 с | 2/3 |
| rutor.info | 200 / 0,36 с | 200 / 0,32 с | 200 / 0,33 с | 3/3 |
| nnmclub.to | 200 / 0,29 с | 200 / 0,31 с | 200 / 0,29 с | 3/3 |

YouTube/rutor/nnmclub теперь 3/3; rutracker — 2/3 (первый запрос не
уложился в 5 с, затем ~20 с). Это лучше предыдущей матрицы, но rutracker
остаётся медленным.

Итог по S1–S5: они не дают ускорения первого холодного запроса на этом
узле. Для первого SYN нужен S6 (DNS-prewarm): имя должно быть известно до
ClientHello, иначе план можно применить только к следующему соединению.

<a id="ev-w2-13"></a>

### W2-13 · S6. DNS-prewarm: реализация и результаты

Источник [W2](#src-w2), строки 349–411.

Связано с находками [DISC-GROUP](findings.md#disc-group).

Использован уже существующий ранний TCP-preflight datapath, а не новый
сетевой движок или хранилище. Включён по умолчанию
(`R2O_EARLY_TCP_PREFLIGHT=1`). Что изменено:

- DNS-ответ локального прокси теперь разбирается и без наблюдённого запроса,
  и при raw-метке/DNAT: вопрос берётся из самого ответа, а DNS-правила
  preflight стоят до `return`-ов в `input`/`output` и считают пакеты.
- Для имени без exact-привязки early preflight выбирает sibling-план по тому
  же ранжированию, что S2: подтверждение на целевом имени, совместимая форма,
  зона, `source`, `verified_by`, successes. На снимке выбран `ecca3899`, а не
  первый по каталогу `9759`.
- Клиентская проба получает форму binding-а (`shape=11`), а не `0`; это
  устранило случай, когда план применялся, но ServerHello не приходил.
- Проверка принимает `404`, если TLS/HTTP-обмен состоялся и имя подтверждено:
  служебные `rrN`-узлы YouTube не отдают `200` на корне.

A/B на том же снимке каталога, 3 холодных прогона, `bindings=0`; перед
каждым первым запросом имя разрешалось через локальный DNS-прокси
(`Resolve-DnsName ... 192.168.1.1`), как это делает браузер.

| Вариант | Прогон | Первый запрос | Второй запрос |
|---|---:|---:|---:|
| baseline 1958 (S1–S5, preflight off) | 1 | 000 / 5,008 с | 404 / 0,128 с |
| baseline 1958 | 2 | 000 / 5,004 с | 000 / 5,004 с |
| baseline 1958 | 3 | 000 / 5,008 с | 404 / 0,132 с |
| новый 1951/2000 (S6, preflight on) | 1 | 404 / 0,257 с | 000 / 5,009 с |
| новый 1951/2000 | 2 | 404 / 0,245 с | 404 / 0,243 с |
| новый 1951/2000 | 3 | 404 / 0,257 с | 404 / 0,244 с |

Первый холодный запрос: baseline — три отказа по 5 с, новый — три ответа
`404` за `0,245–0,257 с`. Это и есть измеренное ускорение первого SYN.
Живой лог нового варианта:

```
ранний TCP-preflight rr1---sn-aj5go5-5i.c.youtube.com 173.194.160.161:443:
  выбран план [ec, ca, 38, 99, ...], SYN удержан до проверки
ранний TCP-preflight rr1---sn-aj5go5-5i.c.youtube.com 173.194.160.161:443:
  полный HTTPS подтверждён (HTTP 404, TLS Some("1.3"), 1561 байт, 78–83 мс),
  ставлю план до ClientHello
ранний TCP-preflight rr1---sn-aj5go5-5i.c.youtube.com 173.194.160.161:443:
  подтверждены APPLIED поколения и TLS-ответ клиента
```

Второй запрос в одном из трёх прогонов всё ещё упирался в 5 с: конкретный
`rrN`-адрес периодически не отвечает на TCP. Это сетевая нестабильность
узла, а не ошибка выбора плана; первый запрос стабилен 3/3.

Матрица после S6 (curl, 3 прохода, каталог не очищался):

| Ресурс | Проход 1 | Проход 2 | Проход 3 | Итог |
|---|---|---|---|---|
| youtube.com | 200 / 0,61 с | 200 / 0,43 с | 200 / 0,59 с | 3/3 |
| discord.com | 200 / 0,22 с | 200 / 0,15 с | 200 / 0,16 с | 3/3 |
| x.com | 200 / 0,70 с | 200 / 0,68 с | 200 / 0,36 с | 3/3 |
| rutracker.org | 200 / 21,01 с | 200 / 19,95 с | 200 / 19,65 с | 3/3 |
| rutor.info | 200 / 0,35 с | 200 / 0,32 с | 200 / 0,31 с | 3/3 |
| nnmclub.to | 200 / 0,37 с | 200 / 0,32 с | 200 / 0,34 с | 3/3 |

Все шесть ресурсов прошли 3/3; YouTube впервые прошёл первый проход без
5-секундного отказа. Rutracker отвечает, но остаётся медленным (~20 с).

<a id="ev-w2-14"></a>

### W2-14 · S7. cluster_id в GroupKey

Источник [W2](#src-w2), строки 412–436.

Связано с находками [DISC-LEARNED-SCOPE](findings.md#disc-learned-scope) · [DISC-GROUP](findings.md#disc-group).

Реализовано расширение существующего `GroupKey`, без нового формата каталога:

- Добавлено поле `cluster_id: u32` с `serde(default)`; 0 не сериализуется и
  означает wildcard. Старые записи без поля читаются как 0.
- `cluster_id_for_endpoint` считает FNV-1a по /24 (IPv4) или /64 (IPv6),
  семейству плана, форме и профилю. Если endpoint не `IP:port` или семейство
  плана неизвестно, возвращается 0.
- `GroupKey::fits` считает 0 wildcard в обе стороны; разные ненулевые
  cluster_id не совпадают. `groups::learn/rebuild/matching` используют это
  через существующие ключи, поэтому голоса разных CDN-кластеров не
  смешиваются, а старый каталог продолжает работать.
- `cluster_id` заполняется в успешном discovery-наблюдении и в observation
  планового отказа; остальные старые пути оставляют 0.
- Unit-тесты: старый JSON читается как 0; wildcard совпадает с ненулевым;
  разные cluster_id не совпадают; одинаковый /24 даёт одинаковый id, другие
  /24, proto, shape или profile — другой; два голоса cluster 7 и один cluster
  8 не образуют группу, а wildcard-наблюдение добавляет третий голос.

Ограничение шага: порог трёх голосов не снижался, межсуффиксный перенос по
cluster_id не включался. Это отдельное решение после проверки на реальных
`rrN`; текущий шаг только не смешивает кластеры и сохраняет старый каталог
как wildcard. **Уточнение 10 декабря:** утверждение «matching используют
это» верно для `match_domain` с ненулевым ключом, но production-путь
`matching_domain_group` передаёт `cluster_id=0`; см. [CLS-03](#ev-cls-03)
и [DISC-CLUSTER-REUSE](findings.md#disc-cluster-reuse).

<a id="ev-w2-15"></a>

### W2-15 · Строгий baseline 1a2fdc2, CPU и память

Источник [W2](#src-w2), строки 437–465.

Строгий baseline собран из `1a2fdc2` в отдельном worktree:
`r2o-controller` SHA-256 `cb44f6e5...`, `r2o-datapath` SHA-256 `57f49beb...`.
Три холодных прогона на `rr1---sn-aj5go5-5i`: первый запрос `000` за
`5,003–5,005 с` во всех трёх; второй — `404/0,524 с` один раз и два отказа
по 5 с. Это хуже baseline 1958, потому что в `1a2fdc2` ещё нет S1–S5.

Новый S7+CPU в том же окне дал `404/0,998 с` в одном прогоне и два отказа
по 5 с. Причина не в выборе плана: в это время весь `/24`
`173.194.160.0/24` перестал отвечать на TCP — `rr2`, `rr3`, `rr4`, `rr5`
тоже дали `000` за 4 с. Поэтому сравнение в этом окне недостоверно.
В предыдущем окне, когда узел отвечал, S6 дал 3/3 за `0,245–0,257 с` против
0/3 за 5 с у baseline. Ранний preflight не может обойти TCP-блокировку
самого `/24`.

CPU: замер по тикам `/proc/<pid>/stat` за 10 с дал ~788 тиков у datapath с
включённым preflight и ~812 с выключенным; controller — ~24–30 тиков.
Основная нагрузка datapath — общая обработка пакетов NFQUEUE, а не early
TCP. Оптимизации (дешёвый DNS-hint, кэш дедлайна, sibling только при
подтверждении на цели, `tcp_443_hint`) убирают лишний разбор и не увеличивают
CPU.

Память: `×2` у Datapath/Controller в старой панели — это отдельные процессы
IPv4 и IPv6. Новый запуск использует один процесс `--both`, поэтому счётчик
должен стать `×1`. Общая сумма RSS по-прежнему может дважды учитывать общие
страницы, о чём предупреждает сама панель. Старый manager из release 1923
был лишним процессом и удалён.

<a id="ev-w2-16"></a>

### W2-16 · Финальная проверка 0040: пустой и накопленный каталог

Источник [W2](#src-w2), строки 466–547.

Связано с находками [DISC-GROUP](findings.md#disc-group) · [VERIFY-MATRIX](findings.md#verify-matrix).

Пустой каталог создан штатной командой `r2o-controller --clear-catalog`
(57 байт, `boxes:[]`), затем 3 прохода без очистки:

| Ресурс | Проход 1 | Проход 2 | Проход 3 | Итог |
|---|---|---|---|---|
| youtube.com | 200 / 0,88 с | 200 / 0,69 с | 000 / 5,00 с | 2/3 |
| discord.com | 000 / 0,33 с | 000 / 0,16 с | 200 / 0,39 с | 1/3 |
| x.com | 000 / 0,40 с | 000 / 0,20 с | 200 / 0,60 с | 1/3 |
| rutracker.org | 000 / 5,00 с | 000 / 5,01 с | 200 / 21,12 с | 1/3 |
| rutor.info | 000 / 5,01 с | 000 / 5,01 с | 200 / 0,50 с | 1/3 |
| nnmclub.to | 000 / 5,00 с | 200 / 0,38 с | 200 / 0,47 с | 2/3 |

Каталог после проходов: `57 байт / 0 привязок` → `57 / 0` → `57 / 0` →
`3172 байта / 8 привязок / 1 наблюдение`. Пустой старт **не даёт 3/3 за три
прохода**; это честный холодный результат.

Тот же выпуск с накопленным каталогом. На финальном `0130` (доверие
наблюдению на цели, SHA `7a84ef…` и `efe3a2…`) получен 6/6:

| Ресурс | Проход 1 | Проход 2 | Проход 3 | Итог |
|---|---|---|---|---|
| youtube.com | 200 / 0,58 с | 200 / 0,41 с | 200 / 0,63 с | 3/3 |
| discord.com | 200 / 0,23 с | 200 / 0,29 с | 200 / 0,44 с | 3/3 |
| x.com | 200 / 0,42 с | 200 / 0,39 с | 200 / 0,47 с | 3/3 |
| rutracker.org | 200 / 19,77 с | 200 / 19,55 с | 200 / 19,55 с | 3/3 |
| rutor.info | 200 / 0,74 с | 200 / 0,57 с | 200 / 0,67 с | 3/3 |
| nnmclub.to | 200 / 0,27 с | 200 / 0,35 с | 200 / 0,33 с | 3/3 |

Повторное использование опыта работает и даёт 6/6 3/3; пустой каталог
остаётся медленным.

Reachable-цель `www.youtube.com` (одобрена как замена недоступного `rr1`):

| Вариант | Прогон | Первый запрос | Второй запрос |
|---|---:|---:|---:|
| strict baseline 1a2fdc2 | 1 | 000 / 5,011 с | 000 / 5,013 с |
| strict baseline 1a2fdc2 | 2 | 000 / 5,012 с | 000 / 5,014 с |
| strict baseline 1a2fdc2 | 3 | 000 / 5,002 с | 000 / 5,001 с |
| новый 0020/0040 | 1 | 200 / 1,068 с | 200 / 1,130 с |
| новый 0020/0040 | 2 | 200 / 1,602 с | 000 / 5,009 с |
| новый 0020/0040 | 3 | 200 / 0,964 с | 200 / 1,119 с |

Первый запрос: 0/3 у strict baseline, 3/3 у нового выпуска. Это подтверждает
пользу изменений на reachable-цели.

В окно, когда `/24` `173.194.160.0/24` отвечал, снят финальный A/B на
бинарнике `0130` с доверием наблюдению на цели:

| Вариант | Прогон | Первый запрос | Второй запрос |
|---|---:|---:|---:|
| strict baseline 1a2fdc2 | 1 | 000 / 5,010 с | 000 / 5,004 с |
| strict baseline 1a2fdc2 | 2 | 000 / 5,006 с | 000 / 5,000 с |
| strict baseline 1a2fdc2 | 3 | 000 / 5,007 с | 404 / 0,116 с |
| новый 0130 | 1 | 404 / 0,367 с | 404 / 0,158 с |
| новый 0130 | 2 | 404 / 0,275 с | 404 / 0,235 с |
| новый 0130 | 3 | 404 / 0,362 с | 000 / 5,005 с |

Первый запрос: **baseline 0/3 за 5 с → новый 3/3 за 0,275–0,367 с**.
Это требуемое доказательство на `rr1`; второй запрос в одном прогоне ещё
упирался в 5 с из-за сетевой нестабильности.

Свежие строки финального бинарника `0130`:

```
SYN 173.194.160.161:443: временная endpoint-проба #6 source_port=59455
  group=false sibling=true ack=Ok(...)

SYN 173.194.160.161:443|rr1---sn-aj5go5-5i.c.youtube.com|1|2:
  sibling-план #6 подтверждён ServerHello за 184 мс, probes_saved=6

SYN 31.13.72.8:443: временная endpoint-проба #7 source_port=51179
  group=true sibling=false ack=Ok(...)

быстрый семейный план raw.githubusercontent.com:
  first_plan_ms=307 probes_saved_family=0
```

`#6` и `group=true` — с бинарника `0130`; `first_plan_ms` — из того же
fast-family кода (прогон `0105`, изменение касалось только early preflight).

<a id="ev-w2-17"></a>

### W2-17 · Порядок внедрения аудита 2

Источник [W2](#src-w2), строки 548–558.

1. **S4, S3** — низкий риск, не меняют формат: не подавлять новый host
   exact-привязкой; разделить TTL endpoint-кэша.
2. **S2, S1** — sibling-слот в SYN и короткая family-фаза; основной выигрыш
   для `rrN`.
3. **S5** — метрики первого плана и fast/sibling хитов, чтобы измерить S1/S2.
4. **S6** — DNS-prewarm, если DNS-прокси уже имеет имя; самый большой
   выигрыш для первого SYN.
5. **S7** — cluster_id после стабилизации S1/S2/S6.

<a id="ev-w2-19"></a>

### W2-19 · Чего не делать

Источник [W2](#src-w2), строки 572–579.

Связано с находками [REJECT-UNVERIFIED](findings.md#reject-unverified).

- Сохранять порог группы выше одного probe-успеха.
- Подтверждать применимость плана по ClientHello и контексту конкретного потока даже при совпадении IP.
- Сохранять общий механизм выбора без отдельных правил для `rrN`, `c.youtube.com` и `googlevideo.com`.
- Ограничивать перенос совпадением проверенного контекста. Учитывать ранний SYN как базовый этап и сохранять правила проекта для малого TCP-окна. [REJECT-WSSIZE](findings.md#reject-wssize) · [REJECT-UNVERIFIED](findings.md#reject-unverified)

<a id="ev-w2-30"></a>

### W2-30 · 9. Слишком широкий перенос подтверждённого плана

Источник [W2](#src-w2), строки 815–835.

Связано с находками [DISC-GENERIC](findings.md#disc-generic).

**Факт по коду.** `matching_generic_recovery_candidates`
(`crates/r2o-controller/src/main.rs:6338-6428`) выбирает план по числу разных
целей и совпадению формы/профиля, без совпадения сервиса или регистрируемой
зоны. Тест `confirmed_plan_is_reused_for_another_domain`
(`main.rs:6435-6455`) прямо использует план `discord.com` для
`rutracker.org`. Вызов происходит после `EVENT_R2O_TCP_SILENT`
(`main.rs:34295-34332`), то есть не на каждом новом домене, а после молчания
TCP.

**Почему это риск.** План, подтверждённый на Discord, может случайно пройти
один HTTPS-запрос к rutracker и быть сохранён, хотя видео/страница будут
ломаться. Это также добавляет пробу до обращения к sibling/family-кандидатам.
Польза переноса реальна для `rrN` одного сервиса; вред — для чужих сервисов.

**Что делать.** Ограничить generic-перенос той же регистрируемой зоной/ролью
(как sibling), либо требовать ≥ 2 независимых целей и подтверждение реального
клиента. Не возвращать generic раньше sibling/family. Это не отменяет
быстрый перенос для `googlevideo.com`/`discord.media`.

<a id="ev-w2-39"></a>

### W2-39 · Что реализовать для детекции и быстрого подбора

Источник [W2](#src-w2), строки 940–946.

Главный принцип: **сначала не запускать поиск, затем запускать короткий, и
только потом — глубокий**. Сейчас R2O умеет и то, и другое, но граница между
«быстро проверить» и «перебирать 67 проб / 240 с» размыта. Предлагается
сохранить существующие компоненты и добавить явные стадии, а не новый движок.

<a id="ev-w2-40"></a>

### W2-40 · Целевая схема

Источник [W2](#src-w2), строки 947–966.

1. **Первый SYN.** Точная привязка каталога → scoped `tcpord` → sibling по
   той же зоне → адресная привязка → базовая SYN-проба. Это уже есть; нужно
   лишь не запускать полный классификатор, если сработала точная/семейная
   привязка.
2. **Первый ClientHello.** Захватить реальный hello клиента и использовать его
   для базовой, split- и контрольной пробы. Синтетический `modern.hex` — только
   если клиентского hello ещё нет. Это убирает главную причину «план работает
   у R2O, но не в браузере».
3. **Fast-фаза.** Не больше 10–12 проб и 6–8 с: база, один разрез, контроль,
   `hello-ack`, короткий HTTP-ответ. Если получен `Clear`, `Prefix`,
   `WholePacket`, `Address` или подтверждённый план — сразу сохранить/вернуть.
4. **Deep-фаза.** Только если fast-фаза дала `Inconclusive`/`Unknown` и ресурс
   реально виден пользователю. Здесь остаются property-пробы, запасная лестница
   и объёмная проверка, но с rate guard и отдельным бюджетом.
5. **Сохранение.** Только 2xx/3xx (или 101), либо после `APPLIED` +
   ServerHello реального клиента. 4xx/5xx — `ProtocolResponse`, не
   `Application`.

<a id="ev-w2-41"></a>

### W2-41 · P0 — без этого скорость не вырастет

Источник [W2](#src-w2), строки 967–976.

| # | Что реализовать | Где | Зачем для скорости | Проверка |
|---|---|---|---|---|
| P0-1 | `probe_client_hello_ack`: `Acked` только по `TIOCOUTQ == 0`; `POLLIN` разбирать как `Replied`/`Closed`, проверять `SO_ERROR` | `crates/r2o-controller/src/response.rs:1135-1223, 1277-1301`; `classify.rs:2568-2575` | Убирает ложный `Response`, после которого поиск плана пропускается, а endpoint уходит в повтор | Юнит accept+close/RST/ServerHello; QEMU с молчащим TLS |
| P0-2 | `Response` при молчащем контроле → `address_response_filter` → `dead_addresses.step()` + следующий DNS-кандидат; не запускать deep-поиск | `classify.rs:2489-2591`; `main.rs:29257-29280, 27377-27404, 27702-27719` | GGC-адрес, с которого режут любой TLS, перестаёт повторяться; сразу берётся рабочий узел | QEMU: TCP OK, TLS нет ни для цели, ни для `example.com`; ожидать address switch без полного перебора |
| P0-3 | `Application` только 2xx/3xx/101; 401/403/404/429/5xx — `ProtocolResponse` | `fetch.rs:2797-2803`; `main.rs:10626-10645` | Не сохраняет «фантомные» привязки, после которых тот же ресурс снова ищется | Таблица статусов; 403-заглушка без текста РКН |
| P0-4 | Токен-бакет на `(SNI, IP)`: 3 новые TLS-попытки/60 с, разнос ≥ 350–400 мс; пауза 120 с при `TCP_OK + TLS_FAIL`; запрет менять профиль под паузой | `raw_probe.rs:220-331`; `main.rs:15351, 15433-15435` | Не даёт Discovery самому включить заморозку 120/600 с — это главный источник «долго и без результата» | QEMU с И-цепочкой; смотреть, что R2O не создаёт >3 сессий/60 с |
| P0-5 | Для обычного `fetch` использовать сохранённый ClientHello клиента; при его отсутствии сохранять привязку как предварительную до `APPLIED` + ServerHello клиента | `fetch.rs:806, 2291`; `main.rs:10897-10901, 11752, 13628`; `initial_https_recovery.rs:46-94` | Убирает ложные подтверждения и повторные поиски из-за несовпадения JA4 | JA4-стенд + три браузера; сравнить `verified_by` и долю отвергнутых привязок |

<a id="ev-w2-42"></a>

### W2-42 · P1 — скорость и устойчивость

Источник [W2](#src-w2), строки 977–986.

Связано с находками [DISC-FAST-DEEP](findings.md#disc-fast-deep) · [VERIFY-ADDRESS-QUARANTINE](findings.md#verify-address-quarantine).

| # | Что реализовать | Где | Ожидаемый эффект |
|---|---|---|---|
| P1-1 | Fast/Deep-стадии с отдельными `probe_limit`/`deadline`; Deep — только по `Inconclusive` и при видимом пользовательском трафике | `main.rs:21592-21731, 29170-29203` | Основной выигрыш: большинство ресурсов закрывается 10–12 пробами, а не 67 |
| P1-2 | Короткий legacy/усечённый `hello-ack` при `NotAcked` полного 1530-байтного hello | `response.rs:1135-1223`; `hello.rs:633-640` | Не путает маленькое окно/PQ с адресным отказом; меньше `Inconclusive` |
| P1-3 | Групповой адресный карантин `/24` или группы обратной DNS — только после 2–3 подтверждённых адресных отказов; каждый новый адрес всё равно проверять | `main.rs:17713-17800` (`R2oDeadAddressCache`) | Меньше повторов на подсети Cloudflare/Amazon и группы GGC |
| P1-4 | Generic-перенос плана — только та же регистрируемая зона/роль; иначе не раньше sibling/family | `main.rs:6159, 6338-6428` | Не тратит пробу на чужой сервис; холодный поиск не ускоряется ценой ложного плана |
| P1-5 | Метрики: `time_to_first_plan`, `probes_per_target`, `fast_path_hit`, `deep_search_rate`, `freeze_suspected`, `address_switch`, `false_binding_demoted` | панель/диагностика | Без них нельзя понять, ускорился ли поиск и не создаёт ли он заморозку |

**Статус P1-5.** Счётчики `time_to_first_plan`, `fast_path_hit`,
`deep_search_rate`, `freeze_suspected`, `address_switch` и
`false_binding_demoted` в панель и диагностику не добавлены. В приёмке
p06m использованы сырые `probes`, `targets`, `bindings`, CPU/RAM и
пользовательский исход загрузки. Находка остаётся открытой: для её
закрытия нужен отдельный цикл телеметрии и сравнение на одинаковом
каталоге, иначе новые счётчики сами по себе не доказывают ускорение.

<a id="ev-w2-43"></a>

### W2-43 · P2 — после P0/P1

Источник [W2](#src-w2), строки 987–996.

- Telegram WSS: измерить JA4, привести к браузерному профилю; 16-КБ туннель —
  нарезка по 4–8 КБ на границе MTProto-пакета.
- Медленный источник (`SourceLimited`), IPv6-адресные привязки, память
  TCP-кортежа, роли Discord, контроль SNI в другом регистре — из
  перенесённого списка.
- Early TCP preflight оставить выключенным до отдельного стенда: он добавляет
  удержание SYN и проверку до ClientHello.

**Статус P2.** Пункты W2-43 остаются открытыми. Для Telegram WSS нужен
замер JA4 и браузерный профиль на отдельном стенде; медленный источник,
IPv6-привязки, память TCP-кортежа, роли Discord и регистр SNI требуют
своих воспроизводимых сценариев. Early TCP preflight не включается по
умолчанию до отдельного стенда с удержанием SYN.

<a id="ev-w2-44"></a>

### W2-44 · Опыт и перенос на другие домены

Источник [W2](#src-w2), строки 997–1020.

**Основа уже есть, новую систему хранения строить не нужно.** В текущем коде
уже работают три слоя переноса:

- `Catalog.domain_state` с `DomainGroup`/`DomainObservation`/`GroupKey`
  (`crates/r2o-controller/src/catalog.rs:50-52, 365-405`);
- обучение групп по суффиксу, выбор плана по голосам, учёт отказов и
  `covering_group` (`crates/r2o-controller/src/groups.rs:65-405`);
- выбор группы для цели и очередь семейных кандидатов
  (`crates/r2o-controller/src/main.rs:6043-6094, 6145-6169`);
- история рецептов `Outcomes`: 64 строки, 8 подсказок, TTL 7 дней, стоимость,
  число проб и запрет для цели (`crates/r2o-controller/src/discovery/outcomes.rs:408-431`;
  `crates/r2o-controller/src/discovery/outcomes/recipes.rs:9-50`);
- roadmap уже описывает этапы 3, 6, 9 и 10: переносимые рецепты, семейства,
  жизненный цикл и индексацию (`docs/discovery-roadmap.md:843-1068,
  2295-2346, 2491-2566, 2804-2884`).

То есть подтверждённый план уже может стать групповым кандидатом для соседнего
имени того же суффикса; новый домен всё равно проходит собственную проверку, а
точная привязка имеет приоритет. Это правильная база. Не хватает не «ещё одного
опыта», а нескольких связок, без которых опыт не попадает на быстрый путь и
переносится слишком широко.

<a id="ev-w2-45"></a>

### W2-45 · Чего не хватает

Источник [W2](#src-w2), строки 1021–1031.

Связано с находками [DISC-LEARNED-SCOPE](findings.md#disc-learned-scope).

| # | Пробел | Факт по коду | Что добавить | Зачем |
|---|---|---|---|---|
| E1 | Групповой план не участвует в первом SYN | `r2o_syn_probe_candidate` всегда начинает с фиксированного плана 7 и ECH-семян (`main.rs:14799-14826`); групповая привязка проверяется только после молчания TCP (`main.rs:34295-34332`) | В `r2o_install_syn_probe`/`r2o_syn_probe_candidate` сначала брать `matching_domain_group`/точную группу, затем scoped `tcpord`, затем фиксированные кандидаты | Новый `rrN` или соседний домен получает известный план уже в SYN, без холодного перебора |
| E2 | `GroupKey` не различает сеть и профиль клиента | `GroupKey` содержит только `transport/family/shape/probe_path/ech_origin` (`catalog.rs:365-371`) | Добавить необязательные `network_id` и `client_profile` (0 = любой, старые записи читаются как wildcard) | Опыт домашней сети/Chrome не должен автоматически применяться в мобильной сети/Firefox; это же защищает от ложного переноса при смене DPI |
| E3 | Generic-перенос стоит раньше sibling/group | `matching_domain_recovery_candidates` при отсутствии группы возвращает `matching_generic_recovery_candidates` до sibling (`main.rs:6159`) | Сначала exact → group → sibling/role; generic — только если ни один не дал кандидата | Не тратит первую проверку на чужой сервис и не размывает опыт |
| E4 | Межсуффиксный перенос держится на эвристике бренда | `r2o_same_service_brand` сравнивает первый ярлык зоны (`main.rs:6318-6328`); `discord.com`↔`discord.gg` проходит, а другие пары того же сервиса — нет | Заменить бренд на **выученный cluster**: общий CNAME/NS из DNS-инвентаря, общий /24/группа обратной DNS, одинаковый план + `BoxRecord.fingerprint` + shape/profile. Если признаков нет — не переносить | Перенос между разными TLD без хардкода доменов; меньше ложных пар вроде `discord.com` → случайный сервис |
| E5 | Групповой выбор не учитывает качество доказательства | `DomainGroup` хранит `plan_id`, `evidence_count`, `at` (`catalog.rs:385-395`); `groups.rs` считает голоса и отказы, но не `verified_by`, стоимость и свежесть | Добавить в наблюдение/группу `source` (client/replay/probe), `last_success`, `cost_ms`, `probes`; при выборе группы сортировать по `Outcomes`-рейтингу; группу с просроченным/слабым доказательством понижать | Клиентское подтверждение должно весить больше probe; старый групповой план не должен вытеснять свежий точный |
| E6 | Нет явной метрики переноса | Счётчики `discovery_recipe_reuse` есть (`main.rs:2987-2998`), но нет `group_hit`/`group_verified`/`transfer_false_positive` | Добавить в диагностику: `group_candidates`, `group_hit`, `group_verified`, `group_rejected`, `transfer_demoted`, `probes_saved` | Без этого нельзя понять, ускоряет ли перенос и не размножает ли ложные привязки |

<a id="ev-w2-46"></a>

### W2-46 · Минимальный MVP

Источник [W2](#src-w2), строки 1032–1053.

Связано с находками [DISC-GROUP-PROOF](findings.md#disc-group-proof).

После `0a8869f` пункты E1, E2, E3 и E5 уже реализованы; актуальные
ограничения и следующий шаг — в разделе «Аудит 2» выше. E4 (выученный
cluster) остаётся следующим крупным шагом.

1. **E1 — групповой план на первый SYN.** В `r2o_install_syn_probe` сначала
   искать точную/групповую привязку для `host` (с учётом `target.shape` и
   `tcp_profile`), затем scoped `tcpord`, затем текущие фиксированные
   кандидаты. План всё равно проверяется реальным ClientHello и APPLIED.
2. **E3 — порядок кандидатов.** exact → group → sibling/role → generic. Это
   одно изменение в `matching_domain_recovery_candidates`, без нового формата.
3. **E2 — сеть/профиль.** Добавить необязательные поля в `GroupKey` и
   `DomainObservation` с обратной совместимостью; старые записи — wildcard.
   Ключ сети: хэш `iface + gateway + DNS resolver + MTU`, без внешнего IP.
4. **E5 — качество.** Для группового кандидата использовать существующий
   `Outcomes::ranking` и `verified_by`; `DomainGroup` не должен повышаться
   после одного probe-успеха без клиента.
5. **E4 — выученный cluster.** После MVP: объединять домены в cluster по
   общему CNAME/NS, /24/обратной DNS и одинаковому плану+box+shape. Никаких
   списков доменов; при сомнении `cluster_id=0`.

<a id="ev-w2-47"></a>

### W2-47 · Что это даёт

Источник [W2](#src-w2), строки 1054–1067.

- Новый домен того же суффикса: групповой план в первом SYN + одна проверка
  вместо 10–67 проб.
- Новый `rrN`/соседний узел: 1–2 проверки, без холодного sweep.
- Новый домен другого TLD, но того же выученного cluster: кандидат ещё до
  классификатора, с обязательной проверкой.
- Если групповой план не подошёл: fast-классификатор, затем deep; опыт не
  блокирует обычный путь.

Главное ограничение: **перенос — это только порядок кандидатов, а не
подтверждение**. Любая новая цель проходит собственную проверку; `A` не
подтверждает `B`. Это уже правило roadmap (этап 3) и его нужно сохранить.

<a id="ev-gt-00"></a>

### GT-00 · Перенос группового опыта: живая проверка A→B

Источник [GT](#src-gt), строки 1–4.

Дата: 2026-12-08. Роутер: OpenWrt aarch64, `root@192.168.1.1`.

<a id="ev-gt-01"></a>

### GT-01 · Развёрнутый выпуск

Источник [GT](#src-gt), строки 5–12.

- Активный выпуск: `r2o-20261208-1843-log-a5ef7fe`.
- `r2o-controller`: SHA-256 `cb44f6e554516f98449cafea42b2deb13422057033cd37c43ded0a3947ecf3ff`.
- `r2o-datapath`: SHA-256 `57f49bebe19bf15b5472d84523934cd6d0c360c3ef9af72f66553ff7a9ba223d`.
- Установка выполнена через `r2o-manager install-local` с атомарной сменой слота.
- Временные файлы `/tmp/r2o-*` удалены; в `/tmp` остался только ранее существовавший `donor-catalog.json`.

<a id="ev-gt-02"></a>

### GT-02 · Совместимость старого каталога

Источник [GT](#src-gt), строки 13–19.

До развёртывания каталог содержал 78 наблюдений и 2 группы в старом формате:
`network_id`, `client_profile`, `source`, `verified_by`, `cost_ms`, `probes`,
`last_success` отсутствовали. Новый контроллер загрузил его командой
`--check-catalog`: «каталог исправен: 8 коробок, 125 активных привязок».

<a id="ev-gt-03"></a>

### GT-03 · A→B

Источник [GT](#src-gt), строки 20–70.

Связано с находками [DISC-GROUP](findings.md#disc-group).

Исходная группа: `facebook.com`, план `8b83a2c8da775a3d7ec08401918ce058`,
форма 11. Новый хост B: `business.facebook.com` (своей привязки не имел),
endpoint `57.144.244.141:443`.

Наблюдалось в журнале контроллера:

- `SYN 57.144.244.141:443: временная endpoint-проба #6` — групповой план
  выбран первым SYN-кандидатом после того, как для endpoint уже был
  зафиксирован ClientHello.
- `семейная проба business.facebook.com: ... APPLIED=true, подтверждено=true`.
- Групповой план `8b83...` получил ServerHello на реальном ClientHello B,
  после чего B сохранил собственную привязку.

После проверки каталог содержит отдельную привязку B:

```json
{"kind":"name","target":"business.facebook.com",
 "plan_id":"8b83a2c8da775a3d7ec08401918ce058","level":3,
 "transport":6,"family":4,"shape":13,"tcp_profile":2,
 "verified_by":1,"input":1,"budget":2}
```

и отдельное наблюдение B:

```json
{"name":"business.facebook.com",
 "plan_id":"8b83a2c8da775a3d7ec08401918ce058",
 "shape":13,"network_id":13515433243184042656,
 "client_profile":2,"evidence":1,"source":1,
 "last_success":1796740207}
```

Страница `https://business.facebook.com/` открылась в браузере с текстом
«Meta for Business (ранее — Facebook for Business)». Привязка A не была
скопирована на B: B получил собственную запись с собственной формой и
профилем.

Для проверки на время был добавлен маршрут `/32 57.144.244.141` через
`192.168.1.1` (тогда этот адрес уходил в VPN-туннель). Маршрут удалён
автоматически по таймеру; временных файлов `/tmp/r2o-*` на роутере не
осталось, кроме штатного каталога `/tmp/r2o`.

После отключения VPN маршрут по умолчанию на ПК пошёл через
`192.168.1.1`, поэтому проверка повторена без временных маршрутов:
`developers.facebook.com` и `m.facebook.com` открылись через роутер.
`developers.facebook.com` получил собственную привязку
`06af5a47d1fcedc9b74775997d087192` и отдельное наблюдение; временных
маршрутов `57.144.*` в таблице ПК не осталось.

<a id="ev-gt-04"></a>

### GT-04 · Пробы и время

Источник [GT](#src-gt), строки 71–83.

- До изменения первый SYN нового endpoint не имел группового кандидата и
  начинал с фиксированного кандидата `#0`; до рабочего плана могло
  потребоваться до шести SYN-проб.
- После изменения групповой план ставится кандидатом `#6` и проверяется
  одной реальной пробой. `probes_saved` теперь увеличивается на фактические
  пропущенные кандидаты `0..5` в момент установки групповой пробы, а не
  считается как `verified * 6`.
- В журнале для B зафиксировано подтверждение ServerHello; длительность
  попытки в строке семейной пробы — 108 мс. `time_to_first_plan_ms`
  заполняется в момент первого подтверждения группового плана.

<a id="ev-gt-05"></a>

### GT-05 · A/B на одном каталоге

Источник [GT](#src-gt), строки 84–128.

Связано с находками [TLS-HTTP-STATUS](findings.md#tls-http-status) · [DISC-GROUP](findings.md#disc-group).

Проверка выполнена на одном снимке каталога с группой `facebook.com` и без
привязки `mbasic.facebook.com`:

- старый бинарник `r2o-20261208-1838-baseline` (HEAD `a5ef7fe`): для
  `mbasic.facebook.com` семейная проверка получила `кандидатов=1`,
  группового кандидата `#6` нет; попытка заняла `8095 мс`,
  `APPLIED=true`, `подтверждение=false`.
- новый бинарник `r2o-20261208-1842-exact-a5ef7fe` на том же снимке:
  `SYN 57.144.248.141:443|mbasic.facebook.com|1|2: групповой план #6 не дал
  ответа за 600 мс`, затем семейная проба плана группы `8b83...` заняла
  `8324 мс`, `APPLIED=true`; повторный `curl` к `mbasic.facebook.com`
  вернул `200`, в каталоге появилась привязка `mbasic.facebook.com` к плану
  группы `8b83...` с `input=2`.
- Для проверки точной привязки после восстановления каталога в журнале
  зафиксировано: `SYN ... точная именная привязка для touch.facebook.com уже
  есть, временная проба не ставится`.

`probes_saved` в новом выпуске увеличивается на фактические пропущенные
кандидаты `0..5` при установке `#6`; после установки групповой пробы
печатается значение счётчика в строке подтверждения.

Финальная чистая последовательность на выпуске
`r2o-20261208-1843-log-a5ef7fe`:

- взят не привязанный к каталогу `b-graph.facebook.com`
  (`57.144.244.1:443`);
- два запроса подряд вернули `400` (`BG_A=400`, `BG_B=400`), то есть
  прикладной HTTPS-ответ получен;
- в журнале:

```text
SYN 57.144.244.1:443: временная endpoint-проба #6 source_port=60774 group=true ...
SYN 57.144.244.1:443|b-graph.facebook.com|1|2:
групповой план #6 подтверждён ServerHello за 87 мс, probes_saved=6
```

То есть `probes_saved=6`, `time_to_first_plan` = 87 мс, группа проверена
реальным ClientHello/APPLIED, а не заранее.

`R2O_DISABLE_GROUP_TRANSFER` — диагностический выключатель для такого A/B;
после проверки сервис перезапущен без него, переменная в окружении
контроллера отсутствует.

<a id="ev-gt-06"></a>

### GT-06 · Тесты

Источник [GT](#src-gt), строки 129–138.

- `cargo test -p r2o-controller --lib` на aarch64: 772 passed, 0 failed.
- `cargo test -p r2o-controller --bin r2o-controller` на aarch64: 564 passed, 0 failed.
- `tests/groups.rs`: 8 passed.
- `tests/catalog.rs`: 25 passed, 1 не запускается при кросс-сборке
  (`donor_catalog_import_cli_reports_and_publishes_the_migration` обращается
  к `CARGO_BIN_EXE_r2o-controller` по пути сборочной машины Windows).
- `cargo fmt --all -- --check` — успешно.
- `scripts/release_notes.py check` — успешно.

<a id="ev-field"></a>

## Стендовые эксперименты и полевая приёмка

[Связанные находки](findings.md#verify-matrix)

- [W1-17 · План проверки по этапам](#ev-w1-17)
- [W1-18 · Этап A. Дешёвые и независимые (находки 3, 8, 5)](#ev-w1-18)
- [W1-19 · Этап B. Обучение и перенос (находки 1, 2)](#ev-w1-19)
- [W1-20 · Этап C. PQ и запись (находка 4)](#ev-w1-20)
- [W1-21 · Этап D. Полевая приёмка](#ev-w1-21)
- [W1-22 · Реализация и замеры 2026-12-07](#ev-w1-22)
- [W1-23 · №3: A/B на молчащем TLS-сервере](#ev-w1-23)
- [W1-24 · №1: проверка кодека и выбора](#ev-w1-24)
- [W1-25 · №4: проверка на профиле PQ](#ev-w1-25)
- [W1-26 · Page-level A/B №1/№4: временные планы не применились](#ev-w1-26)
- [W1-27 · №1: рецепт multicut по фактическому ECH ClientHello](#ev-w1-27)
- [W1-28 · Discord voice/stream: не трогать активный медиапоток](#ev-w1-28)
- [W1-29 · Холодный и повторный прогон](#ev-w1-29)
- [W1-30 · Деплой](#ev-w1-30)
- [W1-31 · Поведение в панели](#ev-w1-31)
- [W1-32 · Прямой доступ к госуслугам и myschool](#ev-w1-32)
- [W1-33 · Живые поиски: прогресс и результат](#ev-w1-33)
- [W1-34 · Открытые вопросы](#ev-w1-34)
- [CM-00 · Холодная матрица после `--clear-catalog` (2026-12-07)](#ev-cm-00)
- [CM-01 · Ограничения](#ev-cm-01)
- [W1-36 · Итог проверки 2026-12-08](#ev-w1-36)
- [W1-37 · Деплой и полевые проверки 2026-12-08](#ev-w1-37)
- [W2-38 · Проверка по ресурсам](#ev-w2-38)

<a id="ev-w1-17"></a>

### W1-17 · План проверки по этапам

Источник [W1](#src-w1), строки 714–715.

<a id="ev-w1-18"></a>

### W1-18 · Этап A. Дешёвые и независимые (находки 3, 8, 5)

Источник [W1](#src-w1), строки 716–724.

1. `cargo test -p r2o-core --lib --no-fail-fast` + новые юнит-тесты
   классификатора (8 переходов) и `find_family` IPv6.
2. `scripts/test-nfq-netns.sh` — добавить три фазы:
   `hello-acked-silent`, `case-variant-sni`, `ipv6-addr-binding`.
3. Ожидаемые числа: `Response` вместо `Inconclusive`; `name_string` вместо
   `Address`; IPv6 6/6 полных ответов.

<a id="ev-w1-19"></a>

### W1-19 · Этап B. Обучение и перенос (находки 1, 2)

Источник [W1](#src-w1), строки 725–732.

1. Новый кодек `RecipeV2` + юнит round-trip.
2. `scripts/test-tcp-order-nfq.sh` — цель A/B с разными именами и IP;
   проверить одну подсказку и полное тело.
3. `flow_journal` + `SourceLimited`: QEMU origin с паузой 2,9 с и
   1 Мбит/с; 0 повторных поисков.

<a id="ev-w1-20"></a>

### W1-20 · Этап C. PQ и запись (находка 4)

Источник [W1](#src-w1), строки 733–740.

1. Юнит на `modern.hex`, первый сегмент 1 440 → `at_prefix`.
2. `test-nfq-netns.sh` — сегментированное приветствие и фильтр ответа;
   полное тело 65 536, SHA-256.
3. Проверить, что повторные передачи с другими границами сегментов
   сохраняют handshake (существующий тест `tls_record.rs:258` расширить).

<a id="ev-w1-21"></a>

### W1-21 · Этап D. Полевая приёмка

Источник [W1](#src-w1), строки 741–751.

Связано с находками [VERIFY-MATRIX](findings.md#verify-matrix).

Один раз очистить каталог штатным способом, затем три полных матричных
прогона с чистой браузерной сессией на каждый ресурс; каталог не чистить
между попытками. Ресурс принят при ≥ 2/3. Отдельно фиксировать:

- время до первого кадра и `Buffer Health`;
- число TCP-подключений до первого кадра;
- `source_limited` против `Response`/`Address`;
- для Discord — вход, обновление, голос, стрим (полный перезапуск).

<a id="ev-w1-22"></a>

### W1-22 · Реализация и замеры 2026-12-07

Источник [W1](#src-w1), строки 752–777.

> [!warning] Маршрут браузерных замеров
> Во время прогонов в Edge Windows направлял трафик к тестовым адресам через
> `throne-tun` (NextHop `172.19.0.2`), а не через R2O. `Find-NetRoute` для
> `142.251.156.4` и `104.16.124.96` вернул `throne-tun`; в таблице маршрутов
> TUN есть `0.0.0.0/5`, `8.0.0.0/7`, `16.0.0.0/4` … `128.0.0.0/3` с метрикой 0.
> Поэтому времена в таблице ниже описывают Throne, а не R2O, и не являются
> приёмкой. R2O-каталог действительно был пуст, но браузерный трафик до него
> не доходил. Добавить `/32` через `192.168.1.1` не удалось: `New-NetRoute`
> вернул «отказано в доступе». Для честного повторного замера нужно отключить
> TUN на время теста, запустить терминал от администратора для `/32`-маршрута
> или использовать клиент за роутером. A/B №3 ниже сделан на самом роутере и
> от этого маршрута не зависит; тесты №1/№4 — детерминированные, без Edge.

Реализованы и собраны для `aarch64-unknown-linux-musl`:

- **№3**: `probe_client_hello_ack` в `response.rs`, ветка `hello-ack` в
  `classify.rs`, тест `hello_ack_tests`.
- **№1**: `MultiCutOrder` в `tcp_order.rs`, поле `r2v` в истории исходов,
  выбор и материализация подсказки в `main.rs`; тесты кодека, материализации
  и выбора.
- **№4**: `ClientHelloRecordSplit::at_prefix` в `tls.rs`, fallback в
  `tls_record_runtime.rs`, тест на профиле `modern.hex`.
- **Поведение**: `signal_human` и пояснение для общей коробки в `live.rs`.

<a id="ev-w1-23"></a>

### W1-23 · №3: A/B на молчащем TLS-сервере

Источник [W1](#src-w1), строки 778–789.

Связано с находками [TLS-ACK](findings.md#tls-ack).

Один и тот же стенд (TCP принимается, ClientHello читается, ответа нет),
старый и новый контроллер, `--classify 127.0.0.1 4443 example.com`:

| Сборка | Вердикт | Проб | Время | `hello-ack` |
|---|---|---:|---:|---|
| старая | `inconclusive` | 93 | 18,6 с | нет |
| новая | `response` | 5 | 12,1 с | `прошло=1` |

На aarch64 пройден `classify::hello_ack_tests`.

<a id="ev-w1-24"></a>

### W1-24 · №1: проверка кодека и выбора

Источник [W1](#src-w1), строки 790–798.

Связано с находками [TLS-MULTICUT](findings.md#tls-multicut).

На aarch64 пройдены `tcp_order::tests` (5/5) и тесты `multicut` (8/8):
round-trip 1/2/8 разрезов, запрет плохих перестановок и дублей,
материализация на ClientHello с другой длиной SNI, сохранение `r2v`,
старое чтение без `r2v`, предел 24 КиБ. Первая page-level попытка не
применилась (ниже); после перехода на рецепт с разрезами от SNI план
применён на Edge в трёх чистых сессиях.

<a id="ev-w1-25"></a>

### W1-25 · №4: проверка на профиле PQ

Источник [W1](#src-w1), строки 799–811.

Связано с находками [TLS-PREFIX](findings.md#tls-prefix).

На aarch64 пройдены 4 теста `tls_record`, включая
`prefix_split_for_post_quantum_hello_inserts_header_at_segment_boundary`:
профиль `modern.hex` 1 530 байт, первый сегмент 1 440, второй заголовок
вставляется на границе, байты handshake сохраняются. После разрешения ECH
GREASE с видимым SNI план `tls-record-split` применён в Edge к
`www.iana.org`: три чистые сессии, 3/3 HTTP 200, `plan_ID=[b2…]`,
`shape=13`, `temporary=false`, зондов 0. Контроль без плана: 1,333/1,539/1,672 с;
с планом: 1,535/1,770/2,596 с. Разница в пределах разброса браузера,
успешность не хуже. Настоящий ECH без видимого SNI не проверялся и
по-прежнему не режется.

<a id="ev-w1-26"></a>

### W1-26 · Page-level A/B №1/№4: временные планы не применились

Источник [W1](#src-w1), строки 812–842.

Связано с находками [VERIFY-ECH](findings.md#verify-ech).

Для проверки был взят доступный `www.iana.org` (`104.18.24.232:443`).
Клиент — `curl` Schannel через R2O; снимок живого ClientHello: 459 байт,
SNI начинается со смещения 131 и занимает 12 байт. В копию пользовательского
каталога добавлялись два варианта: `tls-record-split 10` и многоразрезный
`order 1,3,2` с `input 459 131 12`. Привязки делались как `tcpord`
(shape 8/profile 1 и shape 11/profile 2, порт 443, input 2), потому что
именно так их сохраняет `tcp_order::save`.

| Прогон | HTTP 200 | Медиана | Проб | APPLIED |
|---|---:|---:|---:|---:|
| база без плана | 10/10 | 0,150 с | 0 | 0 |
| `tls-record-split` | 10/10 | 0,178 с | 0 | 0 |
| multi-cut `order` | 10/10 | 0,155 с | 0 | 0 |

Полный HTTPS-ответ во всех прогонах: 200, 4212 байт. RSS контроллера
7,5 МиБ, datapath 4,5 МиБ. Discovery на время теста была отключена
(ручной controller без `--discover`), чтобы автопривязки не подменяли
результат. Но `plan_ID=[a1, b2 …]` и `plan_ID=[b1, c2 …]` в журнале
контроллера не появились; синхронизация каталога сообщала об отвергнутых
планах, а семейства `tls_record` и `tcp_order` остались с нулём привязок.
То есть временные планы были отправлены, но datapath их не установил.

Вывод на момент первой попытки: page-level A/B для №1/№4 **не подтверждён**.
Полный ответ и времена не хуже базы, регрессии в HTTPS нет, но и
измеримого выигрыша нет, потому что план не исполнялся. Причина — установка
`tcpord`-привязки в обход `tcp_order::save`/Discovery; следующий шаг —
получить каталог тем же путём, которым его сохраняет Discovery, либо
разобрать ACK установки `tcpord` в datapath.

<a id="ev-w1-27"></a>

### W1-27 · №1: рецепт multicut по фактическому ECH ClientHello

Источник [W1](#src-w1), строки 843–884.

Связано с находками [TLS-MULTICUT](findings.md#tls-multicut).

Причина отказа Edge: Chrome/Edge меняет длину и порядок расширений между
соединениями. Измеренный план с `input 1729 165 11` отвергался как
`mixed-input`; локальный TCP-релей сохранил соседние ClientHello 1793 байт
(SNI offset 158) и 2064 байт (SNI offset 413). Поэтому измеренная длина и
offset SNI не переносимы на следующее ECH-соединение.

Добавлен режим рецепта: план не содержит численного `input`, а разрезы
заданы якорями `sni_start`/`sni_end`/`sni_middle`. Датапат пересчитывает
их от фактического SNI в `apply_tcp_order`; `Plan::validate` разрешает
`input_len=0` только для такого TLS-рецепта. Ядровой тест применил один
план к двум ClientHello с разным offset SNI (padding 0 и 96) и проверил
побайтовую пересборку.

На Edge `www.iana.org` (`104.18.25.232`, shape 13) рецепт `dddd…`:

| Прогон | HTTP | Время |
|---|---:|---:|
| 1 | 200 | 1,874 с |
| 2 | 200 | 1,577 с |
| 3 | 200 | 1,660 с |

В журнале: `plan_ID=[dd…]`, `shape=13`, `temporary=false`, исполнения
41/49/66/69; строк `план не применён` и `mixed-input` нет. Зондов 0,
CPU 8→14%, RSS контроллера 8,17 МиБ, datapath 5,12 МиБ. Медиана 1,660 с
против 1,770 с у измеренного плана и 1,715 с у контроля — разница в
пределах разброса браузера, успешность 3/3.

Контроллер для ECH-формы теперь формирует рецепт в `Experiment::control`/
`mixed` вместо measured-текста. В проверке выше тестовый каталог был
подставлен вручную, чтобы отделить материализацию от холодного Discovery.

Для холодного пути дополнительно снят запрет `measured_sni`: ECH-форма
TLS 1.3 с видимым SNI теперь допускается к multicut-эксперименту. На
aarch64 выполнен тест `ech_cold_experiment_saves_recipe_without_measured_input`:
кандидаты forward/reverse/mixed компилируются без численного `input`,
`save` создаёт tcpord-привязку shape 13/profile 2 с разрезами
`sni_start`/`sni_end`. Результат: 1 passed. Это подтверждает генерацию и
сохранение рецепта холодной Discovery; полевой холодный поиск на реально
заблокированном ECH-ресурсе ещё нужен.

<a id="ev-w1-28"></a>

### W1-28 · Discord voice/stream: не трогать активный медиапоток

Источник [W1](#src-w1), строки 885–906.

Связано с находками [DISC-DISCORD-ROLE](findings.md#disc-discord-role).

При проверке Discord stream flow `104.29.149.43:19334` после серии STUN-проб
получал вердикт `Blocked { cutoff: 0 }`, и Discovery ставила на следующий
поток временный адресный план. После этого стрим переставал работать; снятие
плана и возврат пользовательского каталога вернули его. Причина — conntrack
уже показывал ответы сервера, но обнаружение смотрело только на ответы
синтетическим зондам.

Исправление: перед установкой временного discovery-плана контроллер читает
conntrack и пропускает установку, если медиапоток уже получает ответы
сервера (`replied`). После развёртывания в журнале для voice
`104.29.136.206:19308` и stream `104.29.149.43:19334`:

```text
поток уже получает ответы, временный план не ставится
```

Пользователь подтвердил: голосовой канал и стрим работают. Зондов 0,
CPU 6%, RSS контроллера 8,26 МиБ, datapath 5,34 МиБ. Прямой замер задержки
стрима не снимался: проверка ручная, по факту воспроизведения.

<a id="ev-w1-29"></a>

### W1-29 · Холодный и повторный прогон

Источник [W1](#src-w1), строки 907–942.

Каталог очищен штатно, пользовательский каталог сохранён на ПК и
восстановлен побайтно (SHA-256 совпал). Замеры в Edge, один и тот же
браузер; R2O-каталог пуст в холодном прогоне и заполнен в повторном.
Браузерный кэш полностью не очищался: cache-busting добавлен только к
документу, поэтому миллисекунды — ориентир, а не чистый A/B по кэшу.

| Ресурс | Холодный, с | Повторный, с | Итог |
|---|---:|---:|---|
| YouTube, главная | 3,05 | 2,00 | загрузилась |
| YouTube, видео 30 с | 30,07 | 30,06 | проиграло |
| x.com | 0,56 | 0,46 | интерфейс |
| rutracker.org | 8,53 | 1,08 | HTTP 200 |
| rutor.info | 0,48 | 0,58 | загрузился |
| nnmclub.to | 1,18 | 0,93 | загрузился |
| Discord, навигация | 1,82 | 0,90 | вход выполнен |

> [!warning] Эти числа не приёмка R2O
> Они сняты через `throne-tun` и годятся только как наблюдение за VPN.
> После исправления маршрута таблицу нужно переснять; текущие значения в
> выводы о выигрыше R2O не входят.

После отключения Throne был один финальный холодный прогон через R2O:
YouTube открылся за 6,4 с до `commit` и 2,0 с до `load`, видео играло
30 с; x.com — 0,79 с; Discord UI загрузился; rutracker.org в этом прогоне
открывался около 34 с. Это не полный матричный прогон: часть страниц не
снималась, поэтому числа приведены как наблюдение, а не как замена
таблицы. Каталог после холодного прогона: 11 целей/привязок, 4 плана,
9 учтённых проб, RSS контроллера 8,35 МиБ, datapath 7,36 МиБ; после
повторного — 23 пробы, те же привязки, RSS 8,36/7,63 МиБ.

В прогонах через Throne видео на 48 минут за 30 с продвинулось только на
10 с при заполненном буфере — это медленный источник, а не регрессия
сборки; трёхминутный ролик в финальном R2O-прогоне прошёл 30 с.

<a id="ev-w1-30"></a>

### W1-30 · Деплой

Источник [W1](#src-w1), строки 943–961.

Старые бинарники сохранены на ПК. После правки панели обновлён единый
multicall: `controller`, `panel`, `telegram`, `manager`, `detect` и `fetch`
указывают на один inode, поэтому во Flash лежит одна копия 8,22 МБ, а не
шесть. `datapath` не менялся. SHA-256:

```text
multicall 1701199f3397957e8a0f6093648c962aac0d13d93a7d6af04af4805f475811f0
datapath  6074deb48f73c555bc372052fc847a94dcea7f46d20653a8066c7df57c1295e2
```

Панель отдаёт новый asset: в нём есть `12e4` (две минуты), отрицательное
правило для «не подтверждена» и текст «Узел не отвечает». Конфигурация не
менялась (`e2e21928…`). Каталог проверен: 16 коробок, 194 активные привязки;
исходный каталог до прогонов сохранён на ПК. Служба работает, IPv4/IPv6
NFQUEUE привязаны. Свободно 73 МБ, временные файлы из `/tmp` удалены,
load average 0,32/0,21/0,28.

<a id="ev-w1-31"></a>

### W1-31 · Поведение в панели

Источник [W1](#src-w1), строки 962–970.

Связано с находками [DISC-PANEL](findings.md#disc-panel).

`signal_human` теперь описывает наблюдаемое соединение без упоминания
причины: обрыв на N КБ, повтор ClientHello, отсутствие ответа, поддельный
RST. Для `box-без-приметы` выводится: «общая коробка: 116 целей и 10 планов;
единое поведение соединения не измерено — смотрите привязки и планы».
Это не классификация: коробка объединяет разные формы TLS и планы, для
неё нет одной измеренной приметы.

<a id="ev-w1-32"></a>

### W1-32 · Прямой доступ к госуслугам и myschool

Источник [W1](#src-w1), строки 971–997.

Связано с находками [DISC-DIRECT](findings.md#disc-direct).

При проверке `www.gosuslugi.ru` в журнале были видны временные планы
`75/76/77`, которые Discovery ставила на endpoint `213.59.254.7:443`.
Сайт при этом открывался напрямую, но временный план ломал его ECH/TLS-
рукопожатие. В каталоге уже была запись `www.gosuslugi.ru` с
`evidence=2` (прямой доступ), но только для формы TLS 1.3 (shape 1), а
поток был ECH/TLS 1.3 (shape 6/10/13).

Добавлены direct-clear наблюдения для `gosuslugi.ru`, `www.gosuslugi.ru`,
`esia.gosuslugi.ru`, `lk.gosuslugi.ru`, `gu-st.ru`, `myschool.edu.ru`,
`login.myschool.edu.ru`, `api.myschool.edu.ru` и
`static.myschool.edu.ru` для форм 1, 2, 6, 8, 9, 10, 11, 12, 13
(IPv4, TCP). Это данные каталога, не хардкод движка: контроллер
устанавливает `SET_BYPASS` для имени и формы, поэтому временные планы
Discovery к этим именам больше не применяются.

Проверка после перезапуска: `www.gosuslugi.ru`, `esia.gosuslugi.ru` и
`lk.gosuslugi.ru` открываются в Edge с HTTP 200 (400/273/0 мс), `curl`
к ним — 200 за 0,07–0,32 с. В журнале контроллера для `213.59.254.7`
больше нет `план применён`. `gu-st.ru` отдаёт 403 с текстом владельца
«Доступ к сайту временно ограничен владельцем веб-ресурса» — это ответ
самого сайта, не R2O. У `myschool.edu.ru` истёк сертификат
(`SEC_E_CERT_EXPIRED`); `curl -k` получает 301, то есть R2O трафик
пропускает, а предупреждение показывает браузер. `api/static` не имеют
A-записи у upstream DNS.

<a id="ev-w1-33"></a>

### W1-33 · Живые поиски: прогресс и результат

Источник [W1](#src-w1), строки 998–1030.

Связано с находками [DISC-PANEL](findings.md#disc-panel).

При приёмке в Edge обнаружились две проблемы панели. Завершённый поиск
исчезал через 5 секунд, поэтому карточку с причиной отказа нельзя было
дочитать. Этап «установка плана не подтверждена» попадал под правило
`/подтвержд/` и отмечал последний этап «Подтверждено» как пройденный,
хотя проверка провалилась.

Исправлено: результат держится в «Живых поисках» две минуты; отрицательные
формулировки относятся к этапу «Проверка»; при провале без сохранённого
этапа дорожка остаётся на «Проверке», а не уходит в «Подтверждено». Если
прямой TCP до цели не установился, карточка пишет «Узел не отвечает» и
отдельно показывает, что прямое подключение не установилось.

Проверка на живом трафике 2026-12-07: в 14:49–14:52 одновременно
отображались `www.krymr.com` (этап «Проверка», 3 кандидата, 11 зондов) и
`www.currenttime.tv` (этап «Распознаём», 1 зонд); дорожка стояла на 5-м и
2-м этапах соответственно. Оба поиска завершились сохранением плана:
`www.krymr.com` — 10 кандидатов/19 зондов, `www.currenttime.tv` — 6/15.
Затем `ru.krymr.com` добавил ещё одну привязку. Каталог вырос с исходных
177 до 194 привязок (в момент проверки — с 181 до 194), планов осталось 34,
счётчик проб 32. Поиски не «висят»: этапы двигаются, результат сохраняется
и остаётся видимым.

Два более ранних поиска `rr3---sn-ug5onuxaxjvh-n8v6` и
`rr3---sn-aj5go5-53` завершились `closed` не из-за ошибки обхода: адреса
`188.43.61.142:443` и `173.194.151.67:443` не принимали TCP ни с роутера
(`r2o-fetch`), ни с ПК (`curl --resolve`) — оба соединения истекли. Для
`rr3---sn-aj5go5-53` позже подтвердилась привязка через другой узел
(11:37), то есть каталог восстановился, хотя конкретный IP остался
недоступен. Это ограничение внешнего узла, а не регрессия сборки; в
панели такие случаи теперь отделены от «обход не подтверждён».

<a id="ev-w1-34"></a>

### W1-34 · Открытые вопросы

Источник [W1](#src-w1), строки 1031–1045.

Связано с находками [VERIFY-VIDEO-SOURCE](findings.md#verify-video-source).

1. Достаточно ли `TIOCOUTQ` для ACK ClientHello на всех целевых ядрах
   (Keenetic 4.x/5.x, OpenWrt)? Нужен стенд, иначе оставить
   `Inconclusive`.
2. Принимает ли конкретный сервер SNI в верхнем регистре? Контроль должен
   быть мягким: провал не доказывает адрес.
3. Не ломает ли ранний разрез записи DPI, который собирает TLS по записям,
   иначе чем поздний? Нужны pcap до/после.
4. Насколько переносимы многоразрезные рецепты между `rrN` одного кластера
   и между кластерами? Это и есть главный измеряемый эффект находки 1.
5. Можно ли автоматически выбирать узел YouTube без DNS-steering, только
   средствами ОС/клиента? Если нет — steering остаётся отдельным
   opt-in с полной проверкой видео.

<a id="ev-cm-00"></a>

### CM-00 · Холодная матрица после `--clear-catalog` (2026-12-07)

Источник [CM](#src-cm), строки 1–26.

Связано с находками [VERIFY-MATRIX](findings.md#verify-matrix).

Источник: `E:\r2o-work\ab\cold-matrix-metrics.json`.
Браузер: Microsoft Edge через Browse extension.
Контроллер: SHA-256 `70fa186f6b898d01eac8c7955ab1139b07416a52980d76d1877f0ace71eb57a6`.
Каталог очищен один раз перед прогоном 1; между прогонами не очищался.

| Ресурс | Прогон 1 | Прогон 2 | Прогон 3 | Итог |
| --- | ---: | ---: | ---: | --- |
| YouTube, главная | 2,909 с | 2,438 с | 2,059 с | 3/3 |
| YouTube, видео | 1,031 с; playback 29,895 с; buffered 75,309 с; readyState 4 | 1,938 с; playback 30,502 с; buffered 80,080 с; readyState 4 | 1,793 с; playback 29,851 с; buffered 72,639 с; readyState 4 | 3/3 |
| Discord UI | 1,708 с; app 0,648 с | 2,022 с | 1,637 с | 3/3 |
| x.com | 19,683 с; HTTP 200 | 0,834 с | 1,206 с | 3/3 |
| rutracker.org | 35,123 с; HTTP 200 | 19,308 с | 9,658 с | 3/3 |
| rutor.info | 1,188 с; HTTP 200 | 0,963 с | 0,826 с | 3/3 |
| nnmclub.to | 23,657 с; HTTP 200 | 1,837 с | 1,190 с | 3/3 |

После прогона:

- probes: 82;
- targets: 21;
- bindings: 21;
- plans: 2;
- RSS controller: 8,36 МБ;
- RSS datapath: 7,32 МБ.

<a id="ev-cm-01"></a>

### CM-01 · Ограничения

Источник [CM](#src-cm), строки 27–36.

Связано с находками [VERIFY-MATRIX](findings.md#verify-matrix).

- Тайминги сняты при фоновой активности (Telegram-канал, opencode и др.),
  поэтому они не являются лабораторно изолированными.
- Discord проверен только на UI; voice/stream не проверялись, для них нужен
  ручной сценарий входа и воспроизведения.
- Это исторический прогон на контроллере `70fa...`, а не на финальном
  выпуске `r2o-20261208-1843-log-a5ef7fe`. Для финального выпуска отдельно
  проверены A→B, `#6`, `probes_saved=6`, `time_to_first_plan=87 мс` и
  exact-name пропуск пробы.

<a id="ev-w1-36"></a>

### W1-36 · Итог проверки 2026-12-08

Источник [W1](#src-w1), строки 1097–1123.

Playwright CLI: `@playwright/test 1.49.1`, канал `msedge`. Команда
`npx playwright test` дала `6 passed, 2 skipped`; пропущены только ручные
проверки авторизованного Edge (x.com и Discord voice/stream). Времена:
YouTube 2,145 с, Discord UI 2,088 с, rutracker 21,240 с, rutor 1,366 с,
nnmclub 1,515 с, YouTube-видео 2,233 с загрузки и +29,955 с playback.

Холодная матрица стартовала с `0 targets / 0 bindings / 0 plans` и
`probes=0`; до первого замера фон добавил 2 привязки. YouTube 1,551 с,
видео 2,339 с и +30,01 с, Discord UI 0,988 с с SSL-ошибкой, x.com 1,273 с
с HTTP-отказом, rutracker 21,516 с, rutor 20,709 с, nnmclub 20,644 с.
После прогона 14 привязок и 2 общих плана; `tcpord`-рецепта
`sni_start/sni_end` нет.

Полевые seed-тесты: `name` seed для example.com не сохранил рецепт;
`tcpord` seed `ffff…` применился (`plan_ID=[ff…]`) и после снятия
временного блока дал 200, но Discovery новый рецепт не сохранила;
`tcpord` seed `abab…` для x.com установился, headless-заход дал таймаут,
нового рецепта также нет. Временное nft-правило снято.

Итог: unit-тест aarch64 подтверждает генерацию и сохранение ECH-рецепта,
но полевой цикл на синтетическом блоке не воспроизводится. Для закрытия
нужен реально блокируемый ECH-ресурс и изолированный клиент или пауза
фона; x.com и Discord voice/stream требуют ручного тайминга в
авторизованном Edge.

<a id="ev-w1-37"></a>

### W1-37 · Деплой и полевые проверки 2026-12-08

Источник [W1](#src-w1), строки 1124–1156.

Связано с находками [TLS-CLIENT-PROOF](findings.md#tls-client-proof) · [VERIFY-ECH](findings.md#verify-ech).

Активный релиз на роутере до 04:57 оставался
`r2o-20261207-0927-c20da11`: контроллер был собран 7 декабря 09:40,
поэтому предыдущие полевые `tcpord`-тесты проверяли старый код без
холодного ECH-сохранения. Новые бинарники собраны из `main` на ПК и
установлены на место файлов активного релиза без новых каталогов:
контроллер `8d2d8aea…`, datapath `9144e8cd…`. Мультиколл-бинарник заменил
также `manager`, `panel`, `telegram`, `detect` и `fetch`; конфигурация
`e2e21928…` не менялась, `/tmp` занят на 1 %.

Полевой тест x.com с seed `acac…` (`split sni_start +2`,
`split sni_end -1`) показал, что seed-привязка сама считается покрывающим
планом: в журнале `план каталога уже покрывает x.com (ECH/TLS 1.3)`,
поэтому холодный ECH-эксперимент не запускался. Браузер пользователя
открыл x.com, Discovery выучила план `7725…` для `x.com`, `jf.x.com` и
`api.x.com`; headless-заход всё равно получил таймаут 20 с. Каталог после
теста восстановлен.

Полевой тест `discord.com` без seed дал `ERR_SSL_PROTOCOL_ERROR` за
974 мс при видимом SNI `discord.com` и форме ECH/TLS 1.3. Discovery
проверила сохранённый семейный план `7725…`: `APPLIED=true`,
`ServerHello=true`, привязка `discord.com` установлена. Новый
`tcpord`-рецепт не понадобился. Текущее состояние: 18 целей, 18 привязок,
5 планов, 32 зонда; тестовые идентификаторы `acac…` и `box-test`
отсутствуют.

Вывод: холодный `tcpord`-рецепт — резервный путь на случай, когда
сохранённый семейный план не проходит. На проверенных блокируемых
ресурсах `7725…` проходит протокольную проверку, поэтому полевой триггер
`Experiment::from_measured` пока не воспроизведён. Генерация и сохранение
рецепта подтверждены unit-тестом aarch64; на роутере теперь запущен код,
который их содержит.

<a id="ev-w2-38"></a>

### W2-38 · Проверка по ресурсам

Источник [W2](#src-w2), строки 915–939.

- **YouTube.** Основные новые риски — адресный фильтр ответа (N2), приём
  4xx/5xx за успех (N5), полное PQ-приветствие при малом окне (N6) и
  медленный источник (N10). GGC-кэши и `videoplayback` отдельно проверялись по
  Wiki `DPI/ttk-youtube-ggc-october-2026` и
  `DPI/googlevideo-pcap-analysis-ttk-october-2026`; R2O по-прежнему не имеет
  исхода `SourceLimited` и не отличает медленный узел от фильтра.
- **Discord.** Голос и стрим уже имеют отдельный `voice_discovery`/STUN/RTP
  путь и точные привязки; новых дефектов в этой части не найдено. Остаётся
  старая находка N13 (роли updates/api/gateway/media). Wiki
  `DPI/subnet-whitelist-blocking-2026` добавляет риск блокировки целых
  подсетей Cloudflare/Amazon; это усиливает N2, а не требует отдельного
  механизма.
- **Telegram.** Проверены `docs/telegram-cloudflare`, `r2o-telegram` routing,
  CF worker/proxy, DC-карта и splitter. 429/503/404 и «чёрная дыра» уже
  обрабатываются (`routing.rs:514-562`, `bridge.rs:636-667`); новые находки —
  N7 (JA4 WSS) и N8 (16-КБ туннель). DC203 через CF proxy использует `kws203`
  (`routing.rs:1359-1362`), поэтому отдельного дефекта DC203 не заявляю.
- **Meta.** Проверены `docs/meta-protection.md`, `meta_dns.rs`, `meta_edge.rs`
  и декабрьские коммиты `a46d21d`/`7c66d66`/`acc5f29`/`6882374`. Привязка
  адреса требует TLS-проверку и исходное имя, поэтому отдельного нового
  дефекта Meta не найдено. Риск N1 (небраузерный проверяющий клиент)
  распространяется и на Meta; N2 применим, если фильтр режет ответ по адресу.

<a id="ev-panel-ui"></a>

## Проверка веб-панели

[Находка PANEL-UI](findings.md#panel-ui) · база `7ee6b345976f91077a9730d4e64786a0e03f5f7c` · исправление `c7a3d5e2bde8e55563e685f7ef401da28b8d4171`. ПК с Windows, сборка `cargo build --locked -p r2o-panel`. Для проверки интерфейса использованы рекомендации Modern Web Guidance по адаптивной вёрстке, диалогам, клавиатуре и ошибкам форм. В [обзоре Zapret Wiki](https://vzvbllsxjz.zapret.moe/Zapret/home) и [BlockCheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck) нет отдельных указаний по доступности интерфейса. При проверке статусов разделяли ошибку чтения, последний доступный снимок и подтверждённый результат.

Playwright 1.62.1 загружал распакованные ресурсы сборки и файлы модуля WARP. Тестовые ответы API формировались из данных [браузерного теста](../../crates/r2o-panel/tests/browser.cjs) и [макета](../../prototype/panel/mock.js). В сценариях менялись состояние каталога, ошибки и задержки ответов. Два повторных запуска Firefox остановились по тайм-ауту при открытии стартовой страницы. После подготовки тестовых данных в отдельном браузере в Firefox прошли все 16 проверок. Устройства и рабочий каталог стратегий не менялись.

| Проверка | Условия | Контрольные точки |
| --- | --- | ---: |
| Вёрстка в Edge 158 | 15 размеров экрана от 320 до 1920 пикселей, две темы, все шесть разделов с раскрытыми подробностями, поиск и мобильное меню | 222 |
| Состояния в Edge | 88 наборов данных при 320 и 1280 пикселях. Обзор и очереди, каталог, Telegram, WARP, обновления, система и диагностика | 176 |
| Дополнительные состояния WARP в Edge | 17 вариантов при 320 пикселях в светлой теме и 1280 пикселях в тёмной. Вместе с основной проверкой WARP получено 68 контрольных точек | 34 |
| Диалоги и формы в Edge | Вход, Workers, CF Proxy, MTProto, доступ, политики, исключения, подтверждения операций и галерея при ширине 320, 640 и 1280 пикселей | 126 |
| Управление в Edge | Клавиатура, ввод с IME, фильтры, смена темы, ограничение движения, принудительные цвета, потеря и восстановление связи | 35 |
| Firefox и WebKit | Все разделы, поиск и диалог доступа при 320 и 1280 пикселях | 16 + 16 |

В 625 контрольных точках итоговой матрицы нет горизонтальной прокрутки страницы, необработанных ошибок JavaScript и вывода `undefined` вместо данных. Отдельно проверены прокрутка внутри таблиц и перенос длинных строк. В 407 контрольных точках axe-core 4.14.1 не сообщил нарушений. Это выборочная автоматическая проверка доступности.

В светлой теме в трёх состояниях WARP обнаружен недостаточный контраст текста ошибок. При чтении списка игр и ошибках операций коэффициент контраста составлял около 2,1 и 2,2 соответственно. После перехода на цвет ошибки текущей темы получено 5,76 и 6,09. Все 17 вариантов WARP повторно проверены в обеих темах при двух размерах окна.

До правки переход через меню не запрашивал новый отчёт, хотя переход по истории браузера запрашивал. После правки на старте вне «Системы» было ноль запросов отчёта, при первом входе, повторном входе и возврате по истории добавлялось по одному. В `verifyPanelInteraction` проверяются также сохранение раздела по ссылке «К содержимому», доступность поиска на телефоне, приход старого ответа Workers после нового, запрет записи после ошибки чтения и видимость сообщения об отказе в управлении диагностикой после перерисовки.

Сборка, `cpu_history.cjs`, `live_page.cjs`, `telegram_flow.cjs` и новый блок `browser.cjs` прошли. Полный `browser.cjs` остановился на проверке установленного WARP в блоке памяти. В Windows нет Linux-каталога `/proc`, поэтому панель сообщает, что измерения недоступны.

Для запуска `cargo test --locked -p r2o-panel --no-fail-fast` на Windows снято ограничение `cfg(unix)` с тестового помощника `proxy_post`. На обеих ревизиях с этим помощником прошли 34 теста, 2 пропущены, 6 завершились с ошибкой. В обоих запусках совпали имена упавших тестов (удалённый доступ, KeenDNS, тайм-аут ответа, запуск CLI и сохранение Workers).

Проверка 11 фрагментов выпуска и 14 тестов журнала изменений прошла. Из 15 тестов генератора заметок прошли 14, тест создания символической ссылки остановлен Windows с ошибкой 1314. Сборок ARM64 и MIPSEL, эмуляции роутера и полевой проверки на Keenetic или OpenWrt не было.

<a id="ev-platform"></a>

## Платформенная приёмка

[Связанные находки](findings.md#plat-ppe)

- [PL-00 · Приёмка платформы Keenetic и OpenWrt](#ev-pl-00)
- [PL-01 · Матрица аудита](#ev-pl-01)
- [PL-02 · Приостановка flow offload на OpenWrt и ImmortalWrt](#ev-pl-02)
- [PL-03 · Использованные реализации](#ev-pl-03)
- [PL-04 · Стенды и нагрузка](#ev-pl-04)
- [PL-05 · Проведение регрессий](#ev-pl-05)
- [PL-06 · Повторная проверка с пустым списком endpoints](#ev-pl-06)
- [PL-07 · Повтор OpenWrt с одинаковым покрытием NFQUEUE](#ev-pl-07)
- [PL-08 · HTTP/3 и разные контексты RPDB](#ev-pl-08)
- [PL-09 · Физическая приёмка](#ev-pl-09)
- [PL-10 · Повтор локального кандидата после 437557d](#ev-pl-10)
- [PL-11 · Программа локальной приёмки QEMU](#ev-pl-11)
- [KP-00 · Физическая проверка PPE и FastNAT](#ev-kp-00)
- [KP-01 · F3. Видимость активного потока](#ev-kp-01)
- [KP-02 · F4. Состояние FastNAT](#ev-kp-02)
- [KP-03 · Границы QEMU](#ev-kp-03)

<a id="ev-pl-00"></a>

### PL-00 · Приёмка платформы Keenetic и OpenWrt

Источник [PL](#src-pl), строки 1–4.

Базовый коммит `af6e8b156bf3cc4615e4764d2cc553ff7476d79f`. Управление firewall и DNS выполняет `r2o-datapath`. Один поток согласования обслуживает обе очереди и получает события по имеющемуся rtnetlink, системным hooks и таймеру `HEAL_EVERY`. Входы init и контроллера сохранены.

<a id="ev-pl-01"></a>

### PL-01 · Матрица аудита

Источник [PL](#src-pl), строки 5–30.

Связано с находками [PLAT-DOH3](findings.md#plat-doh3) · [PLAT-RPDB](findings.md#plat-rpdb) · [PLAT-DNS-BOOTSTRAP](findings.md#plat-dns-bootstrap) · [PLAT-FIREWALL](findings.md#plat-firewall) · [PLAT-ACCOUNT](findings.md#plat-account) · [PLAT-DNS-LEASE](findings.md#plat-dns-lease) · [PLAT-PROOF](findings.md#plat-proof) · [PLAT-PMTU](findings.md#plat-pmtu) · [PLAT-MEMORY](findings.md#plat-memory).

| Дефект | Состояние | Проверка и границы |
| --- | --- | --- |
| F1 — ложный успех iptables status | Исправлен | Ранний RETURN и удаление собственного IPv4 NAT обнаруживаются. После согласования свежие потоки вновь видны NFQUEUE на Linux 3.4 и 4.4. |
| F1a — ложный успех nft status | Исправлен | Проверяются порядок и содержимое цепочек, peer и режим COPY_PACKET. Подмена правила, снятие peer и пересборка fw4 воспроизведены на 6.12. Установка правил и доказательство прохождения потока отражаются отдельно. |
| F2 — пропавший conntrack accounting | Исправлен | Status раздельно показывает sysctl и выборку до 256 записей conntrack. На 6.12 старая LAN/UDP-сессия продолжала обмен без счётчиков, свежая после восстановления попала в NFQUEUE. При недоступном procfs состояние записей явно неизвестно. |
| F3 — область PPE и покрытие пакетов | Требует физического устройства | На OpenWrt подтверждено окно TCP/UDP IPv4/IPv6 и допуск длинных потоков в flowtable. Для Keenetic синтаксис и границы правил проверены, видимость реальных пакетов PPE остаётся открытой. |
| F4 — жизненный цикл FastNAT и потеря значения при restore | Требует физического устройства | На модели vendor sysctl проверены приостановка при старте, восстановление после сетевого события, возврат исходного значения при остановке и повтор после ошибки. Взаимодействие PPE/FastNAT и поведение оригинального NDM требуют проверки на прошивке. |
| F5 — ошибки fw4 reload скрываются | Исправлен | Ошибки записи, commit, reload и read-back сохраняют журнал. Пересборка fw4 восстанавливается без глобальной смены настройки ускорения. |
| F6 — DNS-привязки теряются при rebuild | Исправлен | Проверено восстановление IPv4/IPv6 элементов и остатка TTL на nft, legacy ipset и fallback hash:net. TTL округляется вниз. |
| F7 — DoH3 с UID | Частично исправлен | При потере поддержки UID активный элемент nft приостанавливается. Журнал сохраняет остаток TTL и возобновляет элемент после восстановления возможности у текущего peer. Проверена изоляция UID IPv4/IPv6. Legacy iptables сообщает отсутствие UID-маршрута. Для полного системного DoH3 требуется тест с реальным resolver. |
| F8 — локальный verifier принимается за успех приложения | Исправлен | Источник подтверждения хранится в каталоге. Локальная диагностика различает рукопожатие и полный ответ. LAN-стенд сопоставляет событие с UDP-потоком и планом и проверяет HTTP-статус и тело отдельно. HTTP 503 при APPLIED и рабочем TLS означает недоступность приложения. |
| F9 — локальный и транзитный RPDB | Частично исправлен | При разных селекторах LAN, зонда и raw оригинал передаётся ядру без применения плана и ClientHello. Снимок, запрошенный до последнего изменения сети, не снимает запрет на применение. Проверен разный next hop при одинаковых назначении, метке и oif. Эквивалентность произвольного RPDB/ECMP остаётся открытой. |
| F10 — устаревший PMTU | Исправлен | События маршрута, правила, линка и адреса сбрасывают PMTU через имеющийся rtnetlink. Тест префикса и unit-тест повторного измерения прошли. |
| F11 — отсутствие MemAvailable | Исправлен | Linux 3.4 использует MemFree с частью освобождаемого кэша. Известное давление CPU, conntrack и NFQUEUE учитывается даже при неполном измерении памяти. |
| F12 — восстановление DNS зависит от локального resolver | Частично исправлен | Читаются адреса DoT и URI DoH из `show dns-proxy`. Числовые upstream используются напрямую, для имён bootstrap опрашивает настроенные числовые DNS. Неполный NDM dump сохраняет исключения и явно помечает состояние как degraded. Форматы на двух прошивках и холодный старт с одними именами и недоступным bootstrap ещё требуют проверки. |

Окно входа в flowtable действует с пустым `R2O_SOFTWARE_PATH_ENDPOINTS`. Для точного IP, протокола и порта эта настройка задаёт дополнительное исключение. Пример для контролируемого origin:

```sh
R2O_SOFTWARE_PATH_ENDPOINTS='tcp://192.0.2.10:443 udp://[2001:db8::10]:443'
```

Существующие ускоренные соединения сохраняют состояние до завершения. После пересборки fw4 есть интервал до обработки события согласования. На Keenetic статус показывает наличие PPE, установку правил и состояние FastNAT. На OpenWrt `fw4_admission=bounded` подтверждает состояние правила и цепочки R2O, `lan_coverage=unverified` относится к проверке трафика. За пределами окна обход netfilter возможен. HTTP на портах `HTTP_KEEPALIVE_PORTS` сохраняет видимость последующих запросов.

<a id="ev-pl-02"></a>

### PL-02 · Приостановка flow offload на OpenWrt и ImmortalWrt

Источник [PL](#src-pl), строки 31–36.

Связано с находками [PLAT-FIREWALL](findings.md#plat-firewall).

Приостановка штатного flow offload заменила описанное выше ограниченное окно на OpenWrt и ImmortalWrt. R2O временно заменяет штатное правило допуска и сбрасывает записи flowtable одной nft-транзакцией. На остановке возвращается штатное правило. Состав интерфейсов, приоритет, флаг offload и настройки UCI сохраняются. Статус сообщает `fw4_admission=suspended`, а `lan_coverage=unverified` по-прежнему требует проверки трафиком.

Сценарий `scripts/test-router-flowtable-netns.sh` проверяет реальные правила nft, две NFQUEUE, IPv4/IPv6, пересборку fw4 и сохранение рабочего UDP-соединения при изменении режима. На ImmortalWrt 25.12.2, Linux 6.12.103, в QEMU существующий UDP-поток дал в netfilter 1 из 32 ответов с ускорением и 32 из 32 после запуска R2O на том же сокете. Отдельные проверки подтвердили локальную доставку TPROXY и DNS REDIRECT без пакетов в очереди R2O, а также прямой транзит с Fullcone NAT и видимость начальных пакетов. Матрица без Fullcone прошла на OpenWrt 25.12.5, Linux 6.12.94. Обе виртуальные машины x86-64. Работа MediaTek PPE на KN/NX и аппаратная пропускная способность требуют физических устройств.

<a id="ev-pl-03"></a>

### PL-03 · Использованные реализации

Источник [PL](#src-pl), строки 37–53.

Точные ревизии, функции и лицензии находятся в [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).

| Заимствование | Проверяемый результат | Ресурсный эффект |
| --- | --- | --- |
| DFW | Восстановление с активной очередью проходит через `nft -f` и `iptables-restore --noflush`. Сбой транзакции проверен заглушкой restore. | Один пакет на основную установку nft, один пакет на затронутую таблицу iptables. Временный файл для пакетного ввода не нужен. |
| nlink | Синтетический оборванный multipart dump не заменяет текущий снимок. Тест упорядоченного diff переставляет правило двумя изменениями и удерживает handle оставшейся части цепочки. Повторное применение совпадающих правил создаёт ноль изменений. | Повтор после отказа ограничен 5 с. Действующий сокет маршрутизации переиспользуется для событий линка и адресов. |
| rust-iptables | Тест проверяет порог `-w`, а VM исполняет транзакции на iptables 1.4.21. | Версия читается один раз на семейство в каждом процессе. Регулярные сверки внутри datapath переиспользуют результат. |
| Tailscale linuxfw | Тест различает отсутствующий sysctl, значение 1 и значение 0. Проверка RPDB использует читающий запрос. | Проверка возможностей выполняется вне обработки пакетов и выполняет ноль изменений RPDB. |

Проверены фактические места использования. `platform.rs` адаптирует контракт DFW `FirewallBackend::apply`, а `platform/nft.rs` и `platform/iptables.rs` сохраняют пакетное применение через stdin по образцу backend DFW. Привязка к fw4, журнал FastNAT и DNS lease принадлежат R2O, поскольку DFW работает с firewall контейнеров и не определяет контракт прошивок.

Из nlink использованы логика `dump_frame::classify` и `done_result` в существующем `r2o_route.rs`, `Backoff::delay` в согласовании, `longest_increasing` и упорядоченная часть `plan_chain` в diff принадлежащей R2O цепочки. R2O не подключает целые `ResyncStream`, `DumpStream` и `NftablesConfig`: текущий цикл уже владеет сокетом уведомлений, а сравнивать произвольные nftables-объекты за пределами своей цепочки не требуется. Из rust-iptables фактически адаптированы выбор двоичного файла и порог `-w`. R2O использует пакетные `iptables-restore` для сохранения чужих правил и rollback, поэтому оболочка из отдельных вызовов донорской библиотеки не добавлена. Tailscale дал чтение наличия IPv6 и проверку возможностей IPv6 policy routing в `platform/linux.rs`. Сопоставление контекста LAN, зонда и raw дописано в уже имеющемся разборе RPDB R2O. Тесты Tailscale проверяют возможности, а гарантий для этих трёх контекстов не дают.

Измерения CPU, памяти и размера ниже относятся к сборке в целом. Дельта отдельного донора по CPU и памяти не измерялась.

<a id="ev-pl-04"></a>

### PL-04 · Стенды и нагрузка

Источник [PL](#src-pl), строки 54–78.

- Linux 3.4.113 x86-64 из архива Ubuntu Mainline, userspace LEDE 17.01.7 и iptables 1.4.21. Трафик loopback на тестовом адресе, с реальным Netfilter.
- Linux 4.4.182 x86-64 из LEDE 17.01.7, iptables 1.4.21. Повтор сценариев legacy, loopback.
- Linux 6.12.94 x86-64 из OpenWrt 25.12.5, nftables 1.1.6. Реальный программный транзит между LAN и WAN через две пары veth. Admission в стенде повторяет стандартное выражение fw4.
- Сборки MIPS32 little-endian и ARMv5 musl собраны штатным набором флагов R2O. Двоичный файл x86-64 также собран статически с musl. Зависимости workspace сохранены.

Для парных замеров использованы QEMU TCG, 2 vCPU, 256 МиБ, режим observe, 64 слота для потоков и одинаковая нагрузка без ускорения в обоих вариантах. Одна выборка содержит 400 TCP-передач по 1 МиБ после отдельного прогрева. В таблице медианы трёх выборок и CPU user+system datapath. Значения throughput на loopback и veth описывают соответствующий стенд.

| Ядро и путь | CPU, с на 400 МиБ | RSS, КиБ | PSS, КиБ | Скорость, Мбит/с |
| --- | ---: | ---: | ---: | ---: |
| 3.4.113, iptables, loopback | 1,37 → 1,51 | 1920 → 2060 | 1916 → 2056 | 1162 → 1057 |
| 4.4.182, iptables, loopback | 1,11 → 1,15 | 2268 → 2632 | — | 1626 → 1601 |
| 6.12.94, nftables, LAN → WAN | 3,40 → 3,36 | 2440 → 2836 | — | 478 → 493 |

LEDE и OpenWrt не экспортировали `smaps` для измерения PSS. Три выборки TCG заметно различаются по throughput. Ускорение обычного трафика на физическом устройстве этими числами не измерено.

| Статический datapath, байты | До | После | Изменение |
| --- | ---: | ---: | ---: |
| x86-64 musl | 1 633 640 | 2 009 248 | +23,0% |
| MIPS32LE musl | 1 630 736 | 1 981 620 | +21,5% |
| ARMv5 musl | 1 369 600 | 1 649 952 | +20,5% |

На 6.12.94 две LAN-загрузки по 4 МиБ прошли с сохранением содержимого. Для выбранного TCP/443 получено 54 события NFQUEUE, для соседнего TCP/445 с flowtable — 8. Проверены восстановление после события rtnetlink, откат правила admission и привязка очереди IPv6. На 3.4.113 с выгруженным `ip_set_hash_ipport` подтверждён точный fallback `hash:net`. Отдельно прошли восстановление по изменению адреса, новый IPv4-трафик после исправления accounting и привязка IPv6.

<a id="ev-pl-05"></a>

### PL-05 · Проведение регрессий

Источник [PL](#src-pl), строки 79–84.

Связано с находками [PLAT-DNS-LEASE](findings.md#plat-dns-lease).

`scripts/test-router-firewall.sh` проверяет nftables, ранний RETURN, событие согласования и отключение peer в отдельном сетевом пространстве. `scripts/test-router-dns-route-netns.sh` проверяет IPv4 и IPv6 DNS-привязки. Для ошибок восстановления используются `scripts/test-router-platform-rollback.sh` и `scripts/test-router-ppe-deoffload.sh`. Живые стенды дополнительно удаляют NAT и DNS-таблицу, меняют accounting и сопоставляют обе стороны передачи со счётчиком NFQUEUE.

На хосте тесты datapath дали 444 успешных результата, 23 пропуска и те же 20 отказов EPERM, которые воспроизводятся на базовом коммите. Изолированные прогоны QEMU используют права гостевого ядра. Проверка workspace и кросс-сборки проводились локально.

<a id="ev-pl-06"></a>

### PL-06 · Повторная проверка с пустым списком endpoints

Источник [PL](#src-pl), строки 85–134.

Сравнение новой серии выполнено с `main` на `7a63834`. `scripts/test-router-flowtable-netns.sh` открывает настоящий NFQUEUE в `apply` и передаёт пакеты через гостевой OpenWrt 25.12.5, Linux 6.12.94. Клиент и origin находятся в разных netns. Контрольный счётчик расположен непосредственно перед postrouting NFQUEUE. В обеих сборках клиент получил полные данные. Изменилось окно видимости пакетов.

| Контроль за пакетами ответа | `7a63834` | После |
| --- | ---: | ---: |
| TCP IPv4, передача 4 МиБ | 13 пакетов | 45 пакетов |
| TCP IPv6, передача 4 МиБ | 0 пакетов | 47 пакетов |
| UDP IPv4, 64 ответа | 1 пакет | 9 пакетов |
| UDP IPv6, 64 ответа | 1 пакет | 9 пакетов |

В этой выборке меньше 2% данных TCP прошло через postrouting у кандидата. Оставшийся объём прошёл через flowtable. Восстановление admission после пересборки fw4 проверено вместе со стабильностью handles при повторном применении. Статус обнаруживает исчезновение защиты при наличии работающего слушателя NFQUEUE.

На Linux 6.12.94 шесть парных блоков передавали по 400 МиБ через veth в 25 отдельных TCP-потоках с flowtable. На кандидате замедлились все шесть пар. Медиана парного изменения скорости −12,8%.

| Метрика OpenWrt TCG, 25 × 16 МиБ | `7a63834` | После |
| --- | ---: | ---: |
| Пропускная способность, Мбит/с | 3869,2 | 3272,5 |
| CPU datapath, с | 0,055 | 0,195 |
| RSS datapath, КиБ | 2588 | 2614 |
| События NFQUEUE, медиана | 207 | 1108,5 |
| Потери NFQUEUE, kernel / userspace | 0 / 0 | 0 / 0 |

При одной передаче 400 МиБ медианы составили 5479,7 → 4561,4 Мбит/с. В шести парных замерах изменение лежало от −33,6% до +32,2%, медиана пар −9,9%. Обе нагрузки сохранили рабочую доставку. Причина и размер падения вне QEMU остаются открытыми.

В отдельном Linux 3.4.113 каждый из шести блоков включал все варианты в сбалансированном порядке. В каждой выборке передано 400 × 1 МиБ в `apply` через loopback без ускорения. Варианты загружались в один гость TCG с двумя vCPU, 256 МиБ и одинаковыми параметрами очереди. Медианы относятся к одному набору блоков.

| Метрика Linux 3.4.113 | `7a63834` | Кандидат до оптимизации | После |
| --- | ---: | ---: | ---: |
| Пропускная способность, Мбит/с | 1052,6 | 1078,2 | 1140,8 |
| CPU datapath, с | 1,725 | 1,640 | 1,490 |
| RSS / PSS datapath, КиБ | 2130 / 2126 | 2150 / 2146 | 2150 / 2146 |
| Потери NFQUEUE, kernel / userspace во всех шести выборках | 0 / 0 | 0 / 0 | 0 / 0 |

Кандидат выиграл у `7a63834` в пяти из шести пар. Медиана парного изменения скорости +10,1% к `7a63834` и +3,6% к кандидату до оптимизации. В первой повторной серии `af6e8b1` → `7a63834` дал 1194,9 → 1163,5 Мбит/с и 1,52 → 1,55 с CPU. Размер прежнего эффекта −9% не воспроизвёлся в той серии. В худшей паре финальная версия уступила `7a63834` на 10,3%.

Профиль `/proc` показал нагрузку в основном потоке. На отдельном прогоне `strace -c` при примерно 690 событиях очереди выявил 695 безрезультатных `accept4` для сокета снимков. После его включения в существующий `poll` пустые `accept4` исчезли. Получение приветствия на канале снимков проверено с работающим datapath.

Полный `apply` из пустого каталога подтвердил сохранение STUN-привязки и клиентский ответ на IPv4/IPv6. От первых запросов до сохранения в локальном сценарии заняло 5,88 → 5,97 с для IPv4 и 5,96 → 5,84 с для IPv6. В отдельном сценарии Discord Discovery клиент получил ответ, а после перезапуска вновь применился сохранённый план. В TLS-стенде с локальным origin обе сборки автоматически сохранили план и затем получили HTTP 200 по HTTPS. Проверки QUIC Initial, локального HTTP/3 DNS и DoQ прошли независимо. QUIC-сценарий с пустым каталогом на loopback проверяет запуск подбора, после чего контроллер отклоняет loopback как цель.

На ядре 4.4.182 отдельно прошли восстановление после затенения iptables, потери NAT, события rtnetlink и перестройки правил с DNS-привязками.

| Статический datapath, байты | `7a63834` | После |
| --- | ---: | ---: |
| x86-64 musl | 2 009 248 | 2 049 432 |
| MIPS32r2 little-endian musl | 1 981 620 | 2 020 340 |
| ARMv5 EABI soft-float musl | 1 649 952 | 1 688 032 |

В первом маршрутном тесте одинаковые назначение и `fwmark` дали WAN для локального запроса и `No route to host` для транзитного с `iif`. В новом сквозном тесте оба маршрута достижимы и выбирают разные next hop.

<a id="ev-pl-07"></a>

### PL-07 · Повтор OpenWrt с одинаковым покрытием NFQUEUE

Источник [PL](#src-pl), строки 135–165.

На Linux 6.12.94 повторены шесть блоков с чередованием порядка. TCP передаёт 400 МиБ в 25 отдельных потоках. Используются те же namespace, MTU, очередь, число vCPU и объём RAM. В двух столбцах с окном работает один и тот же ruleset fw4/R2O, включая `CONNBYTES=0:8`. Фиксированный default route ведёт через контролируемый WAN, вне адреса контрольного поиска R2O.

| TCP, 25 × 16 МиБ | `7a63834`, штатный fw4 | `7a63834`, то же окно | Кандидат, то же окно |
| --- | ---: | ---: | ---: |
| Пропускная способность, Мбит/с | 3688,2 | 2701,7 | 3001,6 |
| CPU datapath, с | 0,070 | 0,305 | 0,240 |
| RSS datapath, КиБ | 2494 | 2504 | 2526 |
| События NFQUEUE, медиана | 184 | 1085 | 1109,5 |
| Потери NFQUEUE, kernel / userspace | 0 / 0 | 0 / 0 | 0 / 0 |

При одинаковом ruleset медиана парной разницы скорости кандидата к `7a63834` составила +11,7%. TCP-сегментация меняет точное число событий от выборки к выборке. При сравнении со штатным fw4 медиана парной разницы составила −22,9%. В том сравнении кандидат обрабатывает примерно в шесть раз больше пакетов. Предыдущее −12,8% также сравнивало два разных объёма NFQUEUE. Самостоятельное падение производительности Rust datapath при сопоставимом покрытии не воспроизвелось. Стоимость дополнительного окна относительно штатного fw4 остаётся.

В UDP-прогоне с тем же правилом admission каждый замер использует 128 новых портов и проверяет полезную нагрузку 64 запросов и ответов по 1200 байт на поток. Медианы `7a63834` → кандидат составили 75,5 → 81,7 Мбит/с, 0,475 → 0,380 с CPU, 2452 → 2482 КиБ RSS и 1905,5 → 1904,5 события NFQUEUE, без потерь.

Отдельный фиксированный профиль входа в NFQUEUE и вердиктов снят с `7a63834` и `63982fe`. В этом сценарии контрольный адрес поиска совпадает с локальным адресом роутера, поэтому пакет быстро возвращается ядру без классификации. Обе версии получили ровно 2048 событий NFQUEUE в каждой из шести выборок. Результаты без трассировки составили 87,1 → 95,1 Мбит/с, 0,365 → 0,295 с CPU и 2820 → 2860 КиБ RSS. При `strace -c` обе версии сделали по 1024 `recvfrom` и `sendto`, по 1028 `poll`. У `7a63834` было ещё 1029 пустых `accept4`, у `63982fe` — ноль. Времена под трассировкой исключены из замеров пропускной способности.

| Текущий кандидат, локальный TCP loopback в apply | `63982fe` | После изменения F9 | Медиана парной разницы скорости |
| --- | ---: | ---: | ---: |
| Linux 3.4.113, Мбит/с | 1159,8 | 1211,0 | −0,3% |
| Linux 3.4.113, CPU datapath, с | 1,425 | 1,370 | — |
| Linux 3.4.113, RSS datapath, КиБ | 2148 | 2144 | — |
| Linux 4.4.182, Мбит/с | 1931,5 | 1846,4 | −6,2% |
| Linux 4.4.182, CPU datapath, с | 1,145 | 1,165 | — |
| Linux 4.4.182, RSS datapath, КиБ | 2590 | 2562 | — |

Объём одной выборки legacy — 400 TCP-передач по 1 МиБ. Потери NFQUEUE в этих сериях равны нулю. Снижение на стенде 4.4 требует независимого повтора. Регрессии восстановления NAT, conntrack accounting, DNS lease и привязки очереди прошли на эмулированных старых ядрах.

Локальные статические сборки datapath прошли для x86-64, MIPS32r2 little-endian и ARMv5 soft-float. Размеры после F9 составляют 2 053 768, 2 023 524 и 1 692 168 байт соответственно.

<a id="ev-pl-08"></a>

### PL-08 · HTTP/3 и разные контексты RPDB

Источник [PL](#src-pl), строки 166–171.

Связано с находками [TLS-HTTP-STATUS](findings.md#tls-http-status) · [PLAT-RPDB](findings.md#plat-rpdb).

В QEMU с ядрами 6.12.94 и 6.12.103 LAN-клиент получил HTTP/3 200 с проверкой TLS и тела по IPv4 и IPv6. При `iif rlan lookup 100` с другим шлюзом сохраняются ClientHello и ответ приложения, APPLIED отсутствует. Для `iif lo lookup 101` с эквивалентным следующим узлом первый поток запускает проверку, следующий получает APPLIED. При `iif lo fwmark 45 lookup 100` с другим шлюзом на том же интерфейсе APPLIED снова отсутствует. Проверка на `4471da0` падает на эквивалентном `iif lo`. План для проверки APPLIED устанавливается тестом через обычный управляющий протокол.

Для запуска нужен собранный исполняемый файл из `cargo test --locked -p r2o-controller --test r2o_quic_http3 --no-run`. Путь к нему передаётся через `R2O_HTTP3_LAN_BIN` при запуске `scripts/test-router-flowtable-netns.sh` с правами на создание netns. Путь к локальной сборке datapath задаётся через `R2O_DATAPATH_BIN`.

<a id="ev-pl-09"></a>

### PL-09 · Физическая приёмка

Источник [PL](#src-pl), строки 172–179.

Связано с находками [PLAT-DOH3](findings.md#plat-doh3) · [PLAT-PPE](findings.md#plat-ppe).

Порядок подтверждения F3/F4 и снимки счётчиков описаны в [сценарии для Keenetic](#ev-kp-00).

На Viva KN-1910 и Hopper KN-3810 нужны парные LAN/WAN-трассы и счётчики PPE/FastNAT. По отдельности проверить Ethernet, Wi-Fi, IPoE и PPPoE, IPv4 и IPv6, начало и поздние фазы TCP/QUIC, существующие fast-path bindings и обычный трафик рядом с выбранным. Отдельно воспроизвести дубликаты и порядок NDM hooks, потерю upstream DNS и UID фактического DoH3 resolver. Для сопоставимых CPU, PSS и пропускной способности на физическом роутере нужен одинаковый набор потоков до и после.

Транзитный `apply` с реальными Rutor, X, YouTube и Discord, переключение физического WAN и автоматический выбор QUIC-плана с нуля для недоступного LAN-приложения остаются непроверенными. Гостевые результаты подтверждают программный тракт, восстановление правил и локальные протокольные сценарии. Положительное применение внутри произвольного multi-WAN RPDB, физическая матрица и стоимость раннего окна относительно штатного fw4 остаются открытыми.

<a id="ev-pl-10"></a>

### PL-10 · Повтор локального кандидата после 437557d

Источник [PL](#src-pl), строки 180–201.

Связано с находками [PLAT-DNS-BOOTSTRAP](findings.md#plat-dns-bootstrap) · [PLAT-PROOF](findings.md#plat-proof) · [VERIFY-NFQ](findings.md#verify-nfq).

В каждой строке шесть чередующихся пар, по 25 TCP-соединений по 16 МиБ. Пропускная способность, CPU datapath, RSS и число пакетов приведены как медианы прогонов. Последний столбец — медиана разницы внутри пары. RSS измерен в КиБ, CPU — в секундах guest user + system. Во всех приведённых сериях потери NFQUEUE равны нулю.

| Стенд и контроль | Мбит/с до → после | CPU, с до → после | RSS, КиБ до → после | Пакеты NFQUEUE до → после | Парная разница скорости |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux 4.4.182, `63982fe` → кандидат, одинаковые iptables и окно | 1739,7 → 1725,8 | 1,275 → 1,245 | 2576 → 2610 | 5616 → 5621 | +0,9% |
| OpenWrt 6.12.94, TCP/445 вне `PORTS=443`, `7a63834` → кандидат | 4150,6 → 4241,9 | 0 → 0 | 2448 → 2498 | 0 → 0 | −0,4% |
| OpenWrt 6.12.94, TCP/443, штатный fw4 → защита раннего окна | 3696,5 → 2633,8 | 0,110 → 0,300 | 2498 → 2596 | 226 → 1103 | −22,6% |
| OpenWrt 6.12.94, `7a63834` с тем же окном → кандидат | 2955,1 → 2670,4 | 0,325 → 0,295 | 2510 → 2582 | 1068 → 1066 | −4,4% |
| OpenWrt 6.12.94, `437557d` → кандидат, одинаковое окно | 2598,7 → 2590,1 | 0,285 → 0,280 | 2564 → 2580 | 1102 → 1111 | −0,4% |

Отдельный повтор 4.4 с `437557d` дал медиану +1,4%, диапазон отдельных пар −24,2…+15,2%. Диапазон пар финальной сборки −21,0…+10,4%. Просадка −6,2% в повторных сериях не воспроизвелась. В сравнении TCP/443 со штатным fw4 ядро отправляло в NFQUEUE примерно в 4,9 раза больше пакетов. При сопоставимом покрытии с `7a63834` предыдущая серия дала +0,6%, финальная −4,4% при диапазоне −35,8…+22,9%. Шум QEMU ограничивает точность вывода о скорости. CPU datapath в двух сопоставимых сериях снизился с 0,345 до 0,305 с и с 0,325 до 0,295 с соответственно. На TCP/445 CPU был ниже шага счётчика 0,01 с.

Для Linux 3.4.113 и 4.4.182 на профилях 128 и 256 МиБ прошли `apply`, восстановление iptables и очереди после сетевого события, новый трафик после восстановления accounting и переустановка DNS-привязки. Сценарий Keenetic проверил холодный старт с числовым bootstrap, отсутствие вызова DNS на loopback, сохранение исключения при неполном NDM dump и возврат состояния после восстановления NDM. Проверка FastNAT записала конфликт и read-back на моделируемом sysctl. Гость обнаружил отсутствие vendor PPE и FastNAT.

Сценарий `test-geneva-midpoint-netns.sh --lan-discovery` проверил автоматический подбор TLS из пустого каталога. После начального отказа на контролируемом WAN оригинальный LAN-клиент получил HTTP 200 с проверенным сертификатом и телом. От первого запроса до подтверждения клиента прошло 61 с, включая ожидание записи каталога. В HTTP/3 запущено шесть LAN-сценариев с IPv4/IPv6. Пять получили HTTP 200, шестой намеренно получил HTTP 503 при том же доказательстве исполнения плана. При несовпадении RPDB ответ HTTP 200 сохранён, применение отсутствует. Установка QUIC-плана в этой части стенда производится тестом после отдельного запуска без плана.

QEMU Malta, Linux 6.1.176, MIPS32r2 little-endian и 256 МиБ провёл IPv4 TCP из LAN в WAN через iptables и NFQUEUE. Клиент получил 1 МиБ. Для очереди зарегистрировано 29 пакетов, потерь нет. ARMv5TE и MIPS32r2 также прошли запуск диагностик версий обоих бинарников в QEMU user-mode. По отношению к `437557d` размер статического datapath составляет 2 053 768 → 2 085 256 байт для x86-64, 2 023 524 → 2 049 800 для MIPS32r2 LE и 1 692 168 → 1 713 856 для ARMv5TE.

На OpenWrt QEMU прошли 470 тестов библиотеки datapath, 93 теста его бинарника и последовательный прогон всех 509 тестов контроллера. В отдельных запусках отладочного QUIC-теста под TCG наблюдался тайм-аут Version Negotiation. Проверки и сроки ожидания в исходниках оставлены прежними. В сквозном стенде прошли проверка существующего и нового conntrack, потеря и восстановление UID-возможности, перестройка fw4, изменение RPDB и проверки TLS/HTTP3. CI запускает эти LAN-проверки при следующем утверждённом push.

<a id="ev-pl-11"></a>

### PL-11 · Программа локальной приёмки QEMU

Источник [PL](#src-pl), строки 202–218.

Связано с находками [DISC-IPV6](findings.md#disc-ipv6).

Сценарии используют первоначальную установку, офлайн-переход из подписанного `af6e8b1`, повторную загрузку с тем же `/opt`, прикладные ответы LAN, десятиминутный прогон и проверку исходных настроек после удаления. OpenWrt загружается со штатными procd, fw4 и dnsmasq. При удалении после загрузки сценарий также проверяет отсутствие экземпляра `r2o` в procd. Команды запуска и сборки тестового клиента находятся в [scripts/qemu-platform](../README.md#qemu).

KN-1910 и KN-3810 используют оригинальные SquashFS 5.1.8 и пересборку официального ядра Keenetic 4.9 для Malta. Оригинальный NDM прерывает запуск при несовместимых модулях. `nix-keenetic` обслуживает OPKG, автоподключение USB и lifecycle скриптов. Программный `xt_PPE` и реальный NFQUEUE доступны. Штатный NDM IPC, аппаратный PPE/WHNAT, Wi-Fi и встроенный коммутатор вне области проверки. Офлайн-обновление не требует публикации кандидата или доступа гостя к внешней сети.

На OpenWrt после первого запуска с загрузки удаление оставляло работающий `boot_wait` в procd. Исправление `8817879` вызывает существующий `detach` до удаления init-скрипта. При повторной проверке после загрузки нативный procd не содержал экземпляра `r2o`, а исходные UCI, nftables, учёт conntrack и настройки DNS совпали со снимками.

Чистая установка, офлайн-обновление, автозапуск и удаление с восстановлением исходных настроек прошли на всех трёх гостях. LAN-клиент проверил полезную нагрузку TCP, UDP и DNS по IPv4 и IPv6. OpenWrt дополнительно ответил через штатный dnsmasq. Управляемый TLS-подбор из пустого каталога занял 61 с на каждом госте. Повторный запуск Viva из пустого каталога занял 62 с. После перезапуска процессов сохранённая стратегия дала подтверждённый клиентский HTTP 200 за 7 с на Keenetic и менее 1 с на OpenWrt.

| Гость | Длительность, с | LAN-ответы | Потери NFQUEUE | CPU runtime, с | RSS, КиБ | Дескрипторы |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Viva KN-1910 | 623 | 120/120 | 0 | 6,86 | 8 064 → 8 096 | 37 → 32 |
| Hopper KN-3810 | 614 | 120/120 | 0 | 6,78 | 8 096 → 8 144 | 35 → 32 |
| OpenWrt 25.12.5 | 603 | 126/126 | 0 | 7,54 | 9 164 → 9 936 | 34 → 32 |

Длительность и CPU измерены по гостевым счётчикам. PID и время старта процессов не менялись. OpenWrt показал рост RSS на 772 КиБ без накопления дескрипторов. Такой прогон ограничивает выводы о длительном росте памяти.

<a id="ev-kp-00"></a>

### KP-00 · Физическая проверка PPE и FastNAT

Источник [KP](#src-kp), строки 1–15.

Проверять Viva KN-1910 и Hopper KN-3810 отдельно. Зафиксировать полную версию KeeneticOS, версию кандидата, тип WAN, MTU, включённые IPv4/IPv6, модель LAN-клиента и тип подключения.

Сценарий [diagnose-keenetic-offload.sh](../../scripts/diagnose-keenetic-offload.sh) снимает состояние от root. Он читает sysctl, журнал восстановления, счётчики правил и очередей. В качестве дополнительных аргументов можно указать имена WAN и LAN интерфейсов. Обычный запуск использует активную установку. Для прямого запуска локального datapath задайте `R2O_DATAPATH_BIN`, `R2O_DIR` и действующие параметры платформы.

```sh
MODEL=KN-1910 # На Hopper укажите KN-3810.
sh diagnose-keenetic-offload.sh "$MODEL" before > before.txt
# Запустите контролируемые передачи с LAN.
sh diagnose-keenetic-offload.sh "$MODEL" running > running.txt
# После штатного пересоздания WAN/NDM запустите новые клиентские соединения.
sh diagnose-keenetic-offload.sh "$MODEL" after-ndm > after-ndm.txt
```

<a id="ev-kp-01"></a>

### KP-01 · F3. Видимость активного потока

Источник [KP](#src-kp), строки 16–24.

Связано с находками [PLAT-PPE](findings.md#plat-ppe).

1. Поднимите контролируемый origin за WAN с HTTPS/TCP и HTTP/3/UDP. На LAN проверьте сертификат, код ответа и хеш скачанного файла. Используйте тот же origin для контрольного TCP-порта за пределами настроенного окна захвата.
2. Запустите передачу до старта кандидата. После старта проверьте ту же сессию и новые соединения с новыми исходными портами. Список `R2O_SOFTWARE_PATH_ENDPOINTS` оставьте пустым. Для каждого запроса сопоставьте адреса, порты и время с LAN/WAN-трассами, разницами счётчиков PPE и NFQUEUE и наблюдением ClientHello.
3. Проверьте начало и длинное тело TCP, первые и последующие запросы HTTP keep-alive, QUIC Initial и HTTP/3. Для свежего контролируемого потока требуются видимое начало соединения и полный ответ приложения. Для обычного потока подтвердите сохранение ускорения и сравните полезную скорость, CPU, память и потери с исходной сборкой.
4. Повторите по IPv4/IPv6, Ethernet/Wi-Fi и IPoE/PPPoE, если эти режимы доступны на маршрутизаторе. Снимите данные до и после пересборки firewall и переподключения WAN. Укажите отдельно ранее ускоренные соединения и новые. Если драйвер показывает аппаратные счётчики, приложите дельты вместе с трассами.

`PPE: target=present` и `ipv4_rules=installed(8/8)` подтверждают состояние конфигурации при стандартном наборе правил. Для доказательства покрытия нужен сопоставленный поток. При `unavailable` укажите модель, версию прошивки и отсутствующий интерфейс ядра.

<a id="ev-kp-02"></a>

### KP-02 · F4. Состояние FastNAT

Источник [KP](#src-kp), строки 25–30.

Связано с находками [PLAT-FASTNAT](findings.md#plat-fastnat).

1. Снимите значения до запуска, после запуска, после штатного переподключения WAN/события NDM и после остановки кандидата. Сравните `nf_conntrack_fastnat` и наличие `fastnat_journal`. Снимки должны относиться к одной загрузке.
2. Повторите проверку с обычным потоком и свежим HTTP/3. На работающем R2O ожидается `nf_conntrack_fastnat=0`, в том числе после согласования события NDM. Для свежего потока сопоставьте запись conntrack, счётчики и прикладной ответ. При остановке ожидается значение до запуска, а после успешного чтения этого значения журнал удаляется.
3. При переходе со старого выпуска, оставившего `fastnat.saved`, проверьте сохранение первого снимка в течение запуска и восстановление после остановки. Отказ записи FastNAT и повтор остановки можно проверить на моделируемом sysctl.

<a id="ev-kp-03"></a>

### KP-03 · Границы QEMU

Источник [KP](#src-kp), строки 31–33.

Связано с находками [PLAT-FASTNAT](findings.md#plat-fastnat).

Профили с лимитами памяти 128 и 256 МиБ используют обычный Linux 3.4.113 и 4.4.182. Они проверяют iptables, NFQUEUE, обработку сетевого события, read-back учёта, состояние при отсутствии vendor target и логику журнала на моделируемом sysctl. Стенд NDM использует воспроизводимые ответы CLI. Дополнительный QEMU Malta с Linux 6.1.176 проверяет живой LAN/WAN-транзит статического MIPS32r2 приложения. MT7621AT, EN7528DU, драйверы KeeneticOS, аппаратные bindings, Wi-Fi и физический WAN проверяются на устройствах.

<a id="ev-resources"></a>

## NFQUEUE, CPU, память и размер

[Связанные находки](findings.md#nfq-measure)

- [MEM-LIFETIME · Удержание памяти](#ev-runtime-lifetime)
- [NF-00 · NFQUEUE, CPU и память на mipsel-роутере: разбор диагностики 2026-12-09](#ev-nf-00)
- [NF-01 · Исходные данные](#ev-nf-01)
- [NF-02 · Что показали счётчики](#ev-nf-02)
- [NF-03 · Главная причина лишней нагрузки](#ev-nf-03)
- [NF-04 · HTTP-окно](#ev-nf-04)
- [NF-05 · Проверка на стенде](#ev-nf-05)
- [NF-06 · Память](#ev-nf-06)
- [NF-07 · Что сделать по порядку](#ev-nf-07)
- [W2-49 · CPU/RAM, NFQUEUE и аппаратное ускорение](#ev-w2-49)

<a id="ev-runtime-lifetime"></a>

### MEM-LIFETIME · Срок жизни состояния задач, снимков и системного DNS

13 декабря 2026 года. База `4e7d077`, правки `7ed7e13`, `e224fed`, `856e828`, проверки WARP `4db8719`. [Карточка находки](findings.md#mem-lifetime)

Проведены две серии по четыре цикла на каждую комбинацию версии и архитектуры. Ниже вторая серия без одновременной сборки. Стрелка ведёт от базы к исправлению. Память снята после четвёртого простоя. Перцентили рассчитаны по всем 4 096 клиентским ответам серии для каждой строки и версии.

| Архитектура и процесс | Живой heap, КиБ | PSS QEMU, КиБ | p95, мкс | p99, мкс |
|---|---:|---:|---:|---:|
| ARM64 controller | 2 996 → 354 | 15 153 → 13 785 | 232 → 173 | 499 → 338 |
| ARM64 datapath | 1 492 → 100 | 9 737 → 8 245 | 846 → 799 | 1682 → 1431 |
| MIPSEL controller | 2 192 → 255 | 20 607 → 18 683 | 269 → 258 | 916 → 568 |
| MIPSEL datapath | 1 427 → 71 | 11 195 → 9 567 | 1290 → 1256 | 1966 → 1691 |

Живой heap в КиБ после каждого простоя по 31 секунде

| Архитектура и процесс | Версия | 1 | 2 | 3 | 4 | Живых выделений в конце |
|---|---|---:|---:|---:|---:|---:|
| ARM64 controller | до | 935 | 1 622 | 1 874 | 2 996 | 25 298 |
| ARM64 controller | после | 311 | 336 | 354 | 354 | 1 364 |
| ARM64 datapath | до | 1 492 | 1 492 | 1 492 | 1 492 | 2 605 |
| ARM64 datapath | после | 100 | 100 | 100 | 100 | 45 |
| MIPSEL controller | до | 682 | 1 185 | 1 437 | 2 192 | 25 298 |
| MIPSEL controller | после | 224 | 255 | 255 | 255 | 1 364 |
| MIPSEL datapath | до | 1 427 | 1 427 | 1 427 | 1 427 | 2 605 |
| MIPSEL datapath | после | 71 | 71 | 71 | 71 | 45 |

**Нагрузка.** Тестовые ELF musl, Rust nightly-2026-10-17, opt-level 1, диагностика аллокатора r2o-core, QEMU user 11.1.3, Cortex-A72 и MIPS32r2 soft-float. После 64 запросов прогрева в каждом цикле выполнено по 1 024 запроса. Блоки по 128 чередуются между версиями. Каталог пустой, фоновые измерители Discovery отключены. Клиент на том же ПК отправляет один байт по TCP и ждёт подтверждение завершения операции. Это время локального обработчика в эмуляции. Скорость реальных сайтов и голосовых соединений здесь не измерялась.

**Контроллер.** Чередовались отказ для уже виденной цели и принудительное истечение очереди с подставленным partial размером 256 байт. Для каждого имени создавались запись FLOW_UNFIT и подсказки прямого доступа. Через четыре цикла TRIGGERS / PARTIAL / unfit_plans содержали 4 160 / 2 080 / 4 160 ключей на базе и 0 / 0 / 0 после правок. ru_skip_ips и direct_ok выросли до 4 160 каждый на базе и остались на 512 после правок. История поисков в обеих версиях ограничена 64 целями. Число живых выделений после исправления оставалось равным 1 364. Размер выделений немного менялся при заполнении таблиц. Синтетический случай не устанавливает частоту этих событий на роутере.

**Datapath.** Для каждой операции записан TCP ClientHello и проверено повторное событие v48 из QUIC Initial проекта. После проверки менялся ключ поиска, чтобы одним валидным пакетом заполнить кэш. На базе под нагрузкой и после простоя держалось 512 TCP и 512 QUIC, буферы занимали 79 872 и 1 267 712 байт. После правок под нагрузкой осталось 512 и 412 записей, 79 872 и 523 240 байт. После простоя и штатной очистки оба счётчика равны нулю. Проверки v22 и v48 сравнивают байты. Повторный запрос не продлевает TTL. Снижение числа одновременно доступных снимков может увеличить число промахов на занятом устройстве.

**Границы измерений.** Heap считает действующие выделения Rust. PSS прочитан из smaps_rollup процесса QEMU и включает память эмулятора. Он зависит от распределения общих страниц. Одно наблюдение роста RSS на 6 196 КиБ не позволяет определить причину. Пиковая память аллокатора и полные ряды PSS приведены в CSV. Результаты касаются воспроизведённых путей. На устройстве замеры не проводились.

**Первая серия.** Во время части интервалов на том же ПК шли вспомогательные работы. В первой серии p99 вырос во всех четырёх случаях, сильнее всего у контроллера ARM64 и datapath MIPSEL. Во второй он снизился во всех четырёх. Устойчивое ускорение или отсутствие регрессии на реальной сети этими замерами подтвердить нельзя.

| Архитектура и процесс | Живой heap, КиБ | PSS QEMU, КиБ | p95, мкс | p99, мкс |
|---|---:|---:|---:|---:|
| ARM64 controller | 2 996 → 354 | 14 465 → 13 697 | 218 → 378 | 544 → 1142 |
| ARM64 datapath | 1 492 → 100 | 9 473 → 8 085 | 604 → 625 | 866 → 935 |
| MIPSEL controller | 2 192 → 255 | 19 989 → 18 633 | 289 → 321 | 687 → 962 |
| MIPSEL datapath | 1 427 → 71 | 10 845 → 9 513 | 1246 → 1386 | 1614 → 2867 |

**Системный DNS Telegram.** Четыре цикла по 12 последовательных таймаутов в 12 мс на архитектуру. Управляемый блокирующий вызов ждал сигнала вместо настоящего DNS. После отпускания всех вызовов и 500 мс простоя оставалось ноль работ. Время удержания свободного потока Tokio на стенде составляло 150 мс. Показаны четвёртый цикл и перцентили ожидания по всем 48 таймаутам. Из-за короткой выборки p99 равен максимуму.

| Платформа | Вызовы | Heap под нагрузкой, Б | Heap в простое, Б | PSS под нагрузкой, КиБ | PSS в простое, КиБ | p95 / p99 таймаута, мс |
|---|---:|---:|---:|---:|---:|---:|
| ARM64 до | 12 | 24884 | 18768 | 11143 | 8095 | 13.92 / 19.54 |
| ARM64 после | 4 | 20180 | 18504 | 7943 | 6955 | 19.83 / 26.88 |
| MIPSEL до | 12 | 17464 | 14504 | 7424 | 6216 | 13.87 / 20.98 |
| MIPSEL после | 4 | 15144 | 14368 | 6412 | 6048 | 13.70 / 19.73 |

На исходной версии все 12 вызовов доживали до отпускания. С ограничением четыре слота остаются занятыми до фактического возврата из системной функции. Следующие ожидания отменяются по таймауту до запуска работы. При постоянно зависшем системном DNS эти четыре слота могут оставаться занятыми. Числовые адреса не требуют слота.

**WARP.** В каждом из двух механизмов обновления DNS после 32 повторных проверок по таймеру оставался единственный исходный запрос. В локальном H2-сеансе с окном в один байт сервер не возвращал окно. Пять остановок заняли 250,9–255,1 мс. В `main` уже есть ограничение записи 250 мс. В рабочий код WARP изменения не вносились.

**Проверки.** На ПК в четырёх наборах прошли 1 440 тестов, 37 упали, 37 пропущены штатно. Все 37 сбоев повторены на базе, включая именованные Unix-сокеты и функции ядра NFQUEUE и Netlink. В каждой архитектуре QEMU прошли шесть проверок контроллера и четыре datapath. Тесты двух путей с бюджетом и замещённой попыткой воспроизводили удержание на базе. Проверки описаний выпуска прошли, 15 и 14 тестов. Роутер не использовался.

**Источники.** Изучены статьи Zapret Wiki [WSS для Telegram](https://vzvbllsxjz.zapret.moe/mtproxy/telegram-wss-transport) и [Ограничения WSS](https://vzvbllsxjz.zapret.moe/mtproxy/telegram-wss-limits). Применён принцип раздельного наблюдения ожидания, фактического завершения фоновой работы и простоя. Лимиты буферов и число слотов выбраны для этой реализации. Прямых указаний по аллокатору Rust в этих статьях нет.

<a id="ev-nf-00"></a>

### NF-00 · NFQUEUE, CPU и память на mipsel-роутере: разбор диагностики 2026-12-09

Источник [NF](#src-nf), строки 1–2.

<a id="ev-nf-01"></a>

### NF-01 · Исходные данные

Источник [NF](#src-nf), строки 3–9.

Диагностика снята на релизе `r2o-20261208-1146-cc0dd09-48053064875`
(`mipsel-unknown-linux-musl`, динамическая musl, 2 ядра, 248 МиБ ОЗУ).
Панель показывала 16 поисков, 15 целей в очереди, 10 560 зондов и 67,1 МиБ
суммарного RSS.

<a id="ev-nf-02"></a>

### NF-02 · Что показали счётчики

Источник [NF](#src-nf), строки 10–27.

Связано с находками [PLAT-MEMORY](findings.md#plat-memory) · [VERIFY-NFQ](findings.md#verify-nfq).

- `busy_irq_windows=0` во всех переходах лимита, `cpu_free_pct=94` в момент
  снимка. Прерывания и USB здесь ни при чём: горячее ядро занято
  userspace-датапасом, а не IRQ.
- Датапас — один поток `r2o-datapath-li`: 52–64 % одного ядра в моменты
  нагрузки, 14,7 % в среднем за 5,3 часа. Контроллер в те же моменты даёт
  23–27 %. Вместе они упираются в одно ядро; второе ядро простаивает.
- NFQUEUE периодически уходит в `congested`: `p95` возраста пакета
  65–131 мс, `timed_packets` 286–563, `slow_windows` до 255. При этом
  `depth` часто 0 — пакеты ждут не в глубине очереди, а на обработке.
- Лимитер измерений честно сбрасывает `measurement_limit` до 1 по причине
  `nfqueue`; поэтому 15 поисков ждут по 100–150 с в `queue_ms`. Это защита
  от ещё большей задержки, а не отдельная поломка очереди.
- `runtime.json` свежий, но `report.json` старше на 4 часа
  (`controller_reports.primary.status=stale`, `refresh.status=timeout`).
  Блок `memory_details` в экспорте — старый снимок, а не текущее состояние.

<a id="ev-nf-03"></a>

### NF-03 · Главная причина лишней нагрузки

Источник [NF](#src-nf), строки 28–40.

Связано с находками [NFQ-MEASURE](findings.md#nfq-measure).

Метка измерений (`MEASURE_MARK=47`) отсекала только исходящие пакеты:
`@MEASURE@` стоял в `out`/`dns_output`, но не в обратном направлении.
Ответы сервера на каждый измерительный зонд попадали в NFQUEUE и копировались
в userspace, хотя контроллер читает их напрямую со своего сокета.

Исправление: метка измерения сохраняется в `ct mark`, а `in_rules` возвращает
пакеты с этим `ct mark` до очереди. Для nftables это
`meta mark 47 ct mark set meta mark return` и `ct mark 47 return`; для
iptables — `CONNMARK --save-mark` и `-m connmark --mark 47 -j RETURN`.
DNS-маршрут отдельно не менялся.

<a id="ev-nf-04"></a>

### NF-04 · HTTP-окно

Источник [NF](#src-nf), строки 41–53.

Отдельная проблема — позднее HTTP-окно (`HTTP_KEEPALIVE_PORTS=80`). Правило
`ct original packets @LATE_WINDOW@ queue` стояло без ограничения, поэтому после
первых восьми пакетов в NFQUEUE уходил **весь** HTTP-поток, включая тело
скачивания. На одном CPU-потоке это даёт просадку HTTP-скорости.

Исправление: запросный хвост остаётся полным (он мелкий и нужен для
keepalive/portal), а ответный хвост ограничен первыми восемью пакетами после
основного окна — `9-16`. Первые 8 пакетов в каждую сторону по-прежнему
инспектируются целиком, поэтому запрос, начало ответа и portal-детект не
теряются; тело скачивания после 16-го пакета идёт мимо NFQUEUE.

<a id="ev-nf-05"></a>

### NF-05 · Проверка на стенде

Источник [NF](#src-nf), строки 54–75.

Связано с находками [NFQ-HTTP-WINDOW](findings.md#nfq-http-window).

На aarch64-стенде после применения правил:

```
meta mark 0x0000002f ct mark set meta mark return
ct mark 0x0000002f return
```

`conntrack` содержит записи с `mark=47`, а
`r2o-controller --classify example.com 443 example.com 1 --mark 47`
завершился за 232 мс с вердиктом `clear`. Обычный `curl` через датапас
вернул HTTP 200. То есть измерения идут напрямую, а пользовательский
трафик по-прежнему проходит через NFQUEUE.

После ограничения ответного HTTP-окна (`HTTP_KEEPALIVE_PORTS=80`, запросный
хвост полный, ответный `9-16`) два прогона на стенде дали HTTP cachefly
3,49 МБ/с и Cloudflare 3,33 МБ/с против 1,25–1,75 МБ/с до изменения. HTTPS
на том же стенде в это время дал 2,62 МБ/с, то есть HTTP перестал быть
медленнее HTTPS. Разброс внешней сети большой, поэтому рост «4 → 12 МБ/с»
нельзя приписывать только R2O; правило проверяется детерминированно.

<a id="ev-nf-06"></a>

### NF-06 · Память

Источник [NF](#src-nf), строки 76–88.

Связано с находками [VERIFY-NFQ](findings.md#verify-nfq).

67,1 МиБ — это сумма RSS восьми процессов. Общие страницы musl и библиотек
считаются в каждом процессе; `RssAnon` в снимке: контроллер 6,3 МиБ,
датапас 6,7 МиБ, панель 0,25 МиБ, Telegram 0,75 МиБ — около 14 МиБ
уникальной анонимной памяти. История за 4 часа показывает плато
(контроллер 18,5 → 17,3 МиБ), монотонного роста нет.

Если нужен меньший RSS, а не более честная цифра, следующий шаг — статическая
musl-сборка с mallocng вместо динамической OpenWrt-сборки: она убирает общие
страницы libc и позволяет возвращать освобождённую память. Цена — размер
бинарника и требования к flash.

<a id="ev-nf-07"></a>

### NF-07 · Что сделать по порядку

Источник [NF](#src-nf), строки 89–108.

Связано с находками [VERIFY-NFQ](findings.md#verify-nfq).

1. Обновить релиз с исправлением `ct mark` и проверить `nft list table inet r2o`
   на наличие `ct mark 47 return`.
2. Сузить `PORTS`: по умолчанию там `0:65535`, то есть первые пакеты каждого
   TCP/UDP-потока на любом порту идут в NFQUEUE. Для HTTPS-обхода достаточно
   `PORTS=443,80` (плюс отдельные порты, если они реально нужны). Это самый
   большой резерв CPU на загруженном роутере.
3. Не отключать `HTTP_KEEPALIVE_PORTS` вслепую: после обновления ответный
   HTTP-хвост ограничен `9-16`, а запросный и portal-детект сохранены. Если
   временно ставится `65535`, это только диагностический обход.
4. После обновления сравнить `nfqueue p95` и `measurement_limit` при той же
   нагрузке. Ожидается рост слотов и сокращение `queue_ms`.
5. Для отдельного замера уменьшить `CONNBYTES` с `0:8` до `0:4` (или `0:6`,
   если TLS-ответ перестанет попадать в окно): это пропорционально снижает
   число первых пакетов, проходящих через userspace.
6. Не поднимать `R2O_MEASUREMENT_LIMIT` вручную, пока NFQUEUE перегружен:
   это увеличит задержку пользовательского трафика.
7. Для памяти сравнить `RssAnon`, а не сумму RSS; при требовании к минимуму
   проверить статическую сборку.

<a id="ev-w2-49"></a>

### W2-49 · CPU/RAM, NFQUEUE и аппаратное ускорение

Источник [W2](#src-w2), строки 1076–1097.

Новых утечек или очевидного роста памяти по коду не найдено. Что проверено:

- `plan_done`/`sends_left` ограничивают desync одной попыткой
  (`crates/r2o-datapath/src/engine.rs:981-1050`); после неё план не
  переисполняется на каждом пакете. Это соответствует смыслу `--out-range` из
  Wiki `Zapret2/out-range`.
- На OpenWrt R2O приостанавливает flowtable, на Keenetic — FastNAT/PPE
  (`README.md:171-178`, `router/README.md:52-75`). Это осознанная плата за
  корректность; новых доказательств, что её можно безопасно вернуть, в Wiki
  нет.
- Основное давление на CPU/соединения в этом аудите — не пакетный тракт, а
  property-перебор `raw_probe` (находка 3): 13 проб × 3 повтора плюс запасная
  лестница, без паузы. Это одновременно риск CPU/conntrack и риск заморозки.
- Telegram ограничивает память (`MEMORY_BUDGET_MAX = 192 МиБ`,
  `limits.rs:17`) и число CF-соединений (семафор 8,
  `routing.rs:496`); новых проблем не найдено.
- `initial_https_recovery` и early preflight добавляют фоновые проверки, но
  early preflight по умолчанию выключен; `initial_https_recovery` ограничен
  очередью/сроком. Отдельного измерения CPU в этом аудите не было.

<a id="ev-cls-00"></a>

## Углублённый аудит классификации и выбора планов

Отдельный отчёт: [classification-plan-selection-2026-12-10.md](classification-plan-selection-2026-12-10.md).
Связанные находки: [CLS-AUDIT](findings.md#class-audit),
[DISC-VERDICT-FALLBACK](findings.md#disc-verdict-fallback),
[DISC-CLUSTER-REUSE](findings.md#disc-cluster-reuse),
[DISC-SINGLE-PROOF](findings.md#disc-single-proof),
[DISC-PROPS-GATE](findings.md#disc-props-gate).

### CLS-00 · Метод, ревизия и ограничения

Ревизия `origin/main`:
`f4d8181a843f30cd9adb89f3fb1da5c5990c7df8`.
`git show --stat f4d8181` показывает только `AGENTS.md`, `docs/README.md`,
`docs/audit/findings.md`, `docs/audit/evidence.md`,
`tools/progress_audit.py`; файлов `crates/r2o-controller/src` и
`crates/r2o-datapath/src` в диффе нет. Поэтому код соответствует
`fbfb7bd`.

Изучены Markdown-страницы Wiki (полные URL — в разделе
[Указатель Wiki](#ev-wiki-index)):

- `Zapret/Blockcheck` — виды блокировки, контроль `example.com`,
  несколько адресов, три успешных открытия и объём.
- `Zapret2/verify-strategy` — отличие автоподбора от реального
  приложения, новое соединение, полный обмен.
- `DPI/tspu-inspectors-checkers-2026` — послойные ярлыки, контрольная
  группа, отказ от вывода при сломанном контроле.
- `DPI/dpi-analysis-pipeline` — воронка TCP/IP → TLS → поведение.
- `DPI/tspu-tls-ip-filter-tcp-window-october-2026` — фильтр ответа по
  адресу, TCP-окно, `googlevideo`.
- `DPI/nextdns-doh-sni-block-october-2026` — имя во втором пакете
  ClientHello, малый window.
- `DPI/gemini-tls-drop-claim-check-october-2026` — сервис сам закрыт
  для России, TLS/HTTP при этом отвечают.
- `DPI/tspu-false-blocks-june-2026` — И-триггер, ложные блокировки,
  «через раз».
- `DPI/subnet-whitelist-blocking-2026` — блок подсети, разные адреса.
- `DPI/tspu-disable-quic-chrome` — UDP/QUIC ломается иначе.
- `DPI/ttk-youtube-ggc-october-2026`,
  `DPI/ggc-googlevideo-how-it-works` — разные узлы GGC.
- `DPI/google-dns-8888-block-july-2026`,
  `DPI/tspu-dns-nsdi-dnat-august-2026` — DNS-политика и перехват.

Код прослежен по цепочке
`DiscoveryTarget → classify.rs → ResultKind/Evidence → known plans/group/sibling
→ fallback/props/volume → APPLIED → fetch → Outcomes/Catalog`.
Основные точки: `classify.rs`, `response.rs`, `discovery.rs`,
`discovery/outcomes.rs`, `discovery/outcomes/client.rs`, `catalog.rs`,
`groups.rs`, `fetch.rs`, `main.rs`, `r2o-datapath/src/early_tcp.rs`.

Ограничение: на Windows `cargo test` не собирается, потому что
`getrandom`/`windows-sys` требуют `dlltool.exe`, которого нет в окружении:

```text
error: error calling dlltool 'dlltool.exe': program not found
error: could not compile `getrandom` (lib) due to 1 previous error
warning: build failed, waiting for other jobs to finish...
error: could not compile `windows-sys` (lib) due to 1 previous error
```

Поэтому ниже отдельно указано: подтверждено кодом, подтверждено
существующим unit-тестом, требует Linux netns/QEMU. Полевые прогоны не
выполнялись.

<a id="ev-cls-01"></a>

### CLS-01 · Вердикт не закрывает общий fallback

Связано с [DISC-VERDICT-FALLBACK](findings.md#disc-verdict-fallback) и
[TLS-ADDRESS-RESPONSE](findings.md#tls-address-response).

**Факт по коду.** `known_plans_allowed` (`main.rs:30249-30257`)
включает `Prefix`, `WholePacket`, `Opaque`, `Inconclusive`,
`Poisonable`, `Flaky`; `Address`, `Response`, `Unreachable`, `Clear`,
`NoQuic`, `LocalAddress` туда не входят. Но ниже, в
`main.rs:23645-23674`, `FallbackQueue` создаётся по условию
`outcome.plan_text.is_none() && trial_time_available` без проверки
вердикта. `owned_opaque_fallback` используется только в
`r2o_discovery_volume_recovery` (`main.rs:23612`), не в этом блоке.
`r2o_discovery_volume_recovery_eligible` (`main.rs:29749-29755`)
требует `direct_clear`, поэтому для `Address`/`Response` сразу false.

**Последствие.** Для `Address`/`Response` до 49 запасных плеч; общий cap
67 проб (`main.rs:16369-16371`). Для `Response` каждое плечо может
ждать TLS-таймаут. Для `Address` TCP может устанавливаться, поэтому
счётчик трёх connect-timeout не остановит перебор. `Unreachable`
частично ограничен этим счётчиком, но всё равно делает лишние попытки.

**Сценарий.** `scripts/test-geneva-midpoint-netns.sh --lan-discovery`,
origin принимает TCP, но не отдаёт TLS ни цели, ни контрольному имени.
Ожидание: `Response`, один address switch/quarantine, 0 fallback-проб.
Фактически по коду: `Response` + fallback до конца бюджета.

**Критерий приёмки.** Счётчик `fallback_after_terminal_verdict`
равен 0; для `Address`/`Response` нет роста `candidates`; время задачи
не превышает времени классификатора.

<a id="ev-cls-02"></a>

### CLS-02 · HTTP 403 одновременно «успех» и «повтор»

Связано с [TLS-HTTP-STATUS](findings.md#tls-http-status).

**Факт по коду.** `application_verified` (`fetch.rs:2797-2803`)
истинно при `status >= 200`, кроме `Blocked`/`LegalDenial`/challenge.
`r2o_request_page_budget_from_state` (`fetch.rs:441-579`) для полного
ответа с валидным обрамлением выставляет `Application` при любом
`status != 0`. `r2o_verified_http_response` (`main.rs:11476-11495`)
принимает `200..600`. `r2o_discovery_attempt_result`
(`main.rs:13149-13178`) превращает это в `ResultKind::Application`.

**Существующий тест.** `fetch.rs:7101-7186`
(`tx_packet_budget_repeats_complete_gets_on_the_same_tls_connection`)
подаёт три ответа `403 Forbidden` и утверждает:

```rust
assert_eq!(result.status, 403);
assert!(result.complete);
assert!(result.application_verified);
```

**Второй путь.** `r2o_discovery_settle_direct_http`
(`main.rs:5909-5927`) проверяет `rx.direct_complete`;
`r2o_fetch_result_is_direct_complete` (`fetch.rs:860-868`) требует 2xx.
Полный 403 даёт `direct_clear=false` и `retry_after=15s`
(`R2O_DISCOVERY_INCOMPLETE_RETRY`, `main.rs:16340`). Следующий поток
снова проходит `Clear` → volume → 403 → 15 с.

**Сценарий.** Локальный TLS-origin с режимами 200/403/404/429/503.
Проверить candidate trial и direct clear. Ожидание: 403 —
`ProtocolResponse`, привязки нет; direct path не повторяет 15 с.
Фактически: candidate trial даёт `Application`, direct path — цикл.

**Реализация 11 декабря.** В `R2oRequestPageLevel` добавлен
`ProtocolResponse = 7`. Полный 4xx/5xx с валидным обрамлением
возвращает этот уровень, `application_verified` для него false, а
бюджет пакетов не измеряется. Начальное `application_verified`
ограничено `200..400`; `r2o_verified_http_response` больше не
принимает 4xx/5xx. Тест `complete_4xx_is_protocol_response_not_application`
проверяет 403: `ProtocolResponse`, `NotMeasured`, причина содержит
`HTTP 403`. Тест бюджета переведён на 200 и по-прежнему проверяет
три повторных запроса. Все 69 `fetch::tests` прошли на aarch64.

<a id="ev-cls-03"></a>

### CLS-03 · `cluster_id` не передаётся при выборе группы

Связано с [DISC-CLUSTER-REUSE](findings.md#disc-cluster-reuse) и
[DISC-GROUP-CLUSTER](findings.md#disc-group-cluster).

**Факт по коду.** `matching_domain_group` (`main.rs:6134-6155`)
строит `GroupKey` с `network_id`, `client_profile`, но без
`cluster_id` (`..GroupKey::default()`). `GroupKey::fits`
(`catalog.rs:402-432`) считает `cluster_id == 0` wildcard. Тест
`groups.rs:683-713` проверяет, что явный cluster8 не совпадает с
группой cluster7; production-путь передаёт wildcard и это условие не
срабатывает.

**Последствие.** План группы cluster7 может быть выбран для цели
cluster8. Для GGC это соседние группы серверов в разных городах
(Wiki `DPI/ttk-youtube-ggc-october-2026`). Кандидат будет проверен, но
это лишняя проба и ложное групповое знание.

**Сценарий.** Две группы с разными планами; цель в cluster8.
Ожидание: cluster8 или wildcard, не cluster7. Фактически: cluster7.

<a id="ev-cls-04"></a>

### CLS-04 · Один `Application` создаёт `level: 3`

Связано с [DISC-SINGLE-PROOF](findings.md#disc-single-proof) и
[REJECT-UNVERIFIED](findings.md#reject-unverified).

**Факт по коду.** `bind_confirmed` (`discovery.rs:1925-1941`) для новой
привязки ставит `level: 3`. `r2o_confirm_discovery_outcome`
(`main.rs:11832-11843`) принимает `Verified` от
`r2o_family_recovery_decision`; для HTTP это один полный
`Application`. Цикл кандидата (`main.rs:13680-13685`) выходит, как
только `Verified`, поэтому `R2O_DISCOVERY_CANDIDATE_VERIFY_RETRIES`
(`main.rs:16368`) не требует второго успеха.

**Последствие.** При «через раз» или ложном 403 первый ответ создаёт
сильную привязку, которую использует ранний SYN/preflight. Клиентский
TLS-алерт/`FLOW_UNFIT` может позднее отозвать её
(`discovery/outcomes/client.rs:195-240`), но ценой неудачного потока.

**Сценарий.** Origin: первое соединение 200, следующие RST. Ожидание:
level 2/предварительно после первого, level 3 после второго 200.
Фактически: level 3 после первого.

**Реализация 11 декабря.** Новая probe-привязка создаётся с `level: 2`
и `successes: 1`; при повторном подтверждении `successes` растёт и
при `>= 2` привязка становится `level: 3`. `has_usable_binding` и
`has_usable_profile_binding` больше не считают уровни 1/2 пригодными,
поэтому предварительная привязка не подавляет повторный поиск и не
применяется как сильная. Клиентские/HTTP-подтверждения, приходящие
через `bind_confirmed` с `verified_by=6`, по-прежнему создаются
сильными. Тесты `discovery::tests` — 88 passed, 1 ignored; новые
`provisional_binding_promotes_after_second_confirmation` и
обновлённые проверки `has_usable_binding` прошли на aarch64.

<a id="ev-cls-05"></a>

### CLS-05 · Property-вопросы не задаются при доступном raw

Связано с [DISC-PROPS-GATE](findings.md#disc-props-gate).

`props_eligible` (`main.rs:30258-30262`) требует `!search_owned`.
`search_owned` (`main.rs:13910-13915`) истинно при `raw_usable` и
отсутствии ошибок RST-правил. На Linux `raw_supported()` обычно истинно,
поэтому типичный `Opaque` не доходит до
`r2o_run_discovery_props_questions` (`main.rs:23216-23250`) и уходит в
`FallbackQueue` (`main.rs:23645`). Property-путь остаётся для случая,
когда raw недоступен/сломан.

**Сценарий.** `Opaque` с raw self-test OK; считать пробы и время до
первого плана. Ожидание: 5 вопросов + 1 кандидат; при неудаче —
fallback. Фактически: fallback сразу.

<a id="ev-cls-06"></a>

### CLS-06 · `Response` не становится адресным отказом

Связано с [TLS-ADDRESS-RESPONSE](findings.md#tls-address-response) и
историческим [W2-23](#ev-w2-23).

Подтверждено: `address_failure` выставляется только для
`Verdict::Address` (`main.rs:30269`); `r2o_discovery_retry_after` для
`Response` возвращает `None` (`main.rs:28694-28713`), поэтому endpoint
идёт в failure-backoff 45 с (далее до 5 минут). `R2oDeadAddressCache`
(`main.rs:18705-18816`) не вызывается. Дополнительно CLS-01 показывает,
что fallback при этом не запрещён.

**Сценарий.** Origin принимает TCP, подтверждает ClientHello, но не
отдаёт TLS ни цели, ни `example.com`. Ожидание: один address switch,
0 fallback. Фактически: 45-секундный повтор + fallback.

<a id="ev-cls-07"></a>

### CLS-07 · Локальная ошибка маршрута становится `Unreachable`

Связано с [DISC-TRANSPORT-LOCAL](findings.md#disc-transport-local).

`dial_probe_target_mode` (`response.rs:806-856`) любую ошибку
`connect`/`to_socket_addrs` заворачивает в `ProbeError::Transport`.
`run_with_backend_progress` (`classify.rs:2246-2266`) для не-таймаута
ставит `Verdict::Unreachable`. `ENETUNREACH`, `EHOSTUNREACH`,
`EADDRNOTAVAIL`, `EMFILE`, `EACCES` — локальные причины.
`dns_resolved_route` (`dns_health.rs:300-337`) умеет `NoRoute`, но в
TCP-классификаторе не используется.

**Сценарий.** netns с удалённым маршрутом к цели и контрольным адресом.
Ожидание: `NoRoute`/`LocalError`, не `Unreachable`.

**Реализовано 11 декабря в `r2o-20261211-p04g`.** `ProbeError`
разделён на `NoRoute`, `Local` и `Transport`: `ENETUNREACH`,
`EHOSTUNREACH`, `EADDRNOTAVAIL`, `EAFNOSUPPORT` дают `NoRoute`;
`EMFILE`, `ENFILE`, `EACCES`, `EPERM` — `Local`;
`ECONNREFUSED` остаётся `Transport`. Ошибка разрешения имени тоже
считается локальной. Классификатор выставляет
`Verdict::LocalFailure` с причиной «нет локального маршрута до цели»,
не запускает поиск плана и не назначает 15-секундный повтор.
`Unreachable` остаётся только для удалённого отказа транспорта.

**Стенд на роутере.** Временный маршрут
`ip route add unreachable 192.0.2.0/24`, один зонд к
`192.0.2.1:443`. На `p04f` получено:

```text
вердикт: unreachable
причина: нет TCP до цели: dial tcp 192.0.2.1:443: Host is unreachable
```

На `p04g` в тех же условиях:

```text
вердикт: local_failure
причина: нет локального маршрута до цели: dial tcp 192.0.2.1:443: Host is unreachable
```

Маршрут удалён после пробы, роутер не перезагружался.

**Тесты.** Полный набор `r2o-controller` — 789 passed, 2 ignored.
Добавлены `local_route_failures_are_not_remote_unreachable` (оба
режима семантики, `NoRoute` и `Local`),
`remote_refusal_stays_unreachable`,
`local_connect_errors_are_not_transport_failures`,
`local_failure_has_no_incomplete_retry`; тесты интеграции
`measurement_send_timeout`/`measurement_interruption` обновлены под
новый вариант ошибки.

**Сборка.** controller 9 041 832 байт, SHA-256
`5361c8cebab3c4847d2ded02ecbf929063f1e4222591efd2fbef4c4495acb576`;
datapath после strip 1 853 288 байт, SHA-256
`6ae1614a79ef309aa02d0e8d87488aeb02c034ce53f59816cf4b554dfbe75fb9`.
Резервная копия — `E:\r2o-work\router-backup\audit-20261211-131031`.

<a id="ev-cls-08"></a>

### CLS-08 · DNS-политика `127.0.0.1` даёт `Flaky`

Связано с [DISC-DNS-POLICY](findings.md#disc-dns-policy).

`classify.rs:2192-2201` при loopback/unspecified ставит только reason;
`ClassifyResult::new` инициализирует `Verdict::Flaky`
(`classify.rs:1623-1627`). `r2o_discovery_retry_after` для `Flaky` даёт
15 с (`main.rs:28705-28709`). AGENTS требует фиксировать такой ответ
как DNS-политику.

**Сценарий.** Resolver возвращает `127.0.0.1`; ожидание: один
информативный `DnsPolicy`, 0 TCP-проб. Фактически: `Flaky` и повтор.

**Реализация 11 декабря.** Ветка loopback/unspecified теперь
выставляет `Verdict::LocalAddress` вместо оставленного по умолчанию
`Flaky`. Для этого вердикта уже закрыт content-fallback
(`r2o_discovery_content_bypass_allowed`) и не назначается повтор
через 15 секунд. Тест
`classify::raw_connect_fallback_tests::loopback_and_unspecified_targets_are_local_address`
проверяет `127.0.0.1:443` и `0.0.0.0:443`: `LocalAddress`, 0 проб,
пустой список целей. Тест прошёл на aarch64. Реальные имена матрицы
не затрагиваются, поэтому отдельный A/B для них не требуется.

<a id="ev-cls-09"></a>

### CLS-09 · Адресный `Clear` без проверки приложения

Связано с [DISC-ADDRESS-CLEAR](findings.md#disc-address-clear).

`r2o_discovery_address_direct_clear` (`main.rs:29744-29746`) возвращает
истину для `direct_clear && address_key`; runner выходит до
volume/HTTP (`main.rs:23206-23209`). Классификатор для адресной цели
проверяет сырой ServerHello, без сертификата/ALPN. `fetch` проверяет
сертификат (`fetch.rs:2342-2361`), но для адресного `Clear` не
вызывается.

**Сценарий.** TCP/TLS-ответчик с чужим сертификатом; ожидание: не
`direct_clear`, а `ProtocolResponse`/`Inconclusive`.

<a id="ev-cls-10"></a>

### CLS-10 · Одно контрольное имя и один проход

Связано с [DISC-CONTROL-SINGLE](findings.md#disc-control-single).

`main.rs:30050` использует `disk.rzd.ru`; в full-семантике
`control_ok = measured.pass > 0` (`classify.rs:2464-2468`). Если
контрольное имя само под фильтром, результат — `Inconclusive` или
`Address` (`classify.rs:2651-2658`).

**Сценарий.** Блокировка только контрольного имени; ожидание:
`Inconclusive`, не `Address`. После второго контроля — корректный
вердикт.

<a id="ev-cls-11"></a>

### CLS-11 · VN отвечает, Initial молчит → `NoQuic`

Связано с [DISC-QUIC-INITIAL](findings.md#disc-quic-initial).

`main.rs:39851-39899`: при `control.pass == 0` и
`version_negotiation.pass > 0` ставится `Verdict::NoQuic` с текстом
«хост не обслуживает HTTP/3». VN доказывает наличие QUIC-слушателя;
молчание Initial — фильтр Initial/размера, а не отсутствие сервиса.
Возвращается `Ok(None)`, QUIC-план не предлагается.

**Сценарий.** UDP-ответчик отвечает только на VN; ожидание:
`QuicInitialBlocked`.

<a id="ev-cls-12"></a>

### CLS-12 · Гипотеза о 7-дневном подавлении не подтверждена

Связано с [DISC-NEGATIVE-PROOF](findings.md#disc-negative-proof).

Проверялось, что `r2o_http_failed_completion` (`main.rs:10047-10074`)
с `failed/no-server-response` надолго подавляет план. Формально он
ставит `ResultKind::Rejected`, но `HttpSearchOutcome.evidence`
используется только в `r2o_note_session_result` (`main.rs:33913`), а
`record_session` (`discovery/outcomes.rs:780-807`) обновляет только
диагностику, не `Entry.rejected_at`. История `Outcomes` наполняется
через `Completion::commit`/`record`, куда HTTP-search этот исход не
передаёт. 7-дневного подавления здесь нет; гипотеза отклонена.
Основной путь `r2o_own_plan_failed` (`main.rs:13181-13198`) ставит
`Rejected` только для полного `Blocked`, и это отдельное поведение.

<a id="ev-cls-13"></a>

### CLS-13 · `confirm_clear` выключен в production

Связано с [TLS-CLEAR-CONFIRM](findings.md#tls-clear-confirm).

`ClassifyOptions::default` (`classify.rs:1426-1455`) содержит
`confirm_clear: false`; production-путь (`main.rs:30162-30177`) его не
включает. Строгая ветка (`classify.rs:2279-2337`) с двумя
дополнительными пробами работает только в тестах/явном R2O-пути.

**Сценарий.** Фильтр пропускает 3 соединения, затем режет; ожидание:
`Flaky`/повтор, не `Clear`.

<a id="ev-cls-14"></a>

### CLS-14 · Name-привязка без адреса/кластера

Связано с [DISC-BINDING-ADDRESS](findings.md#disc-binding-address).

`Binding` (`catalog.rs:313-354`) содержит `target`, `port`, `family`,
`transport`, `shape`, `tcp_profile`, `probe_path`, но не IP и не
`cluster_id`. `r2o_early_tcp_candidate` (`main.rs:10398-10560`)
проверяет host/family/shape, а endpoint — только для `kind=addr`.
План, подтверждённый на одном адресе имени, применяется к другому.

**Сценарий.** Два адреса одного имени, один закрыт; ожидание:
повторное подтверждение при смене кластера/адреса.

<a id="ev-cls-15"></a>

### CLS-15 · `POLLIN` считается ACK ClientHello

Связано с [TLS-ACK](findings.md#tls-ack) и историческим
[W2-25](#ev-w2-25).

`probe_client_hello_ack` (`response.rs:1135-1223`) возвращает `Acked`
при `TIOCOUTQ == 0` или при `poll_until(POLLIN)`. `poll_once`
(`response.rs:1277-1301`) возвращает `true` при любом событии, не
проверяя `SO_ERROR` и не читая байт. RST/FIN/TLS-алерт неотличимы от
ACK. Это питает ложный `Verdict::Response`.

**Сценарий.** accept+close, accept+RST, accept+ServerHello. Ожидание:
`Closed`, `Closed`/`Replied`, `Acked`. Фактически: `Acked` во всех
случаях.

<a id="ev-cls-16"></a>

### CLS-16 · Сценарии стенда

Полная таблица — в [отчёте, раздел 9](classification-plan-selection-2026-12-10.md#cls-stand).
База: `scripts/test-geneva-midpoint-netns.sh --lan-discovery`,
`scripts/qemu-platform/tls-origin.py`, `nft`/`tc` в netns. Для каждого
сценария фиксировать: вердикт, `ResultKind`, `APPLIED`, TCP ACK, TLS,
полный HTTP, число проб, время, запись в каталог и повтор на новом
соединении. Критерии: S6/S7/S12 — 0 fallback; S8 — нет `level: 3`;
S11 — 0 TCP-проб; S15 — нет `level: 3` после первого 200; S2–S5 —
полный HTTP на новом соединении.

<a id="ev-cls-17"></a>

### CLS-17 · Сколько плеч в fallback и как их сократить

Связано с [DISC-FALLBACK-LADDER](findings.md#disc-fallback-ladder) и
[DISC-VERDICT-FALLBACK](findings.md#disc-verdict-fallback).

**Факт по коду.** `FallbackQueue::next_candidate`
(`r2o_fallback.rs:147-165`) наполняет очередь пачками по 8, пока
`self.next < 53`. `arm()` (`r2o_fallback.rs:194-255`) задаёт 4 chunk-
плеча (0–3) и 49 не-chunk (4–52): seqovl, badsum/repeats/gap, disorder,
fake_between, oob, seqovl_exact, fixed seqovl. Комментарий бюджета
`main.rs:16369` считает 49 fallback arms, относя chunk-плечи к быстрой
части. `plan_from_arm` (`r2o_fallback.rs:419-431`) может отбросить
`seqovl_exact`, если hello не помещается в `send_cap`; фактическое число
кандидатов зависит от формы и окна.

**Цена.** Цикл `main.rs:24372-24466` берёт по одному кандидату и
останавливается только по времени, общему cap, `APPLIED`/verified,
challenge/denial или трём connect-timeout. Деления на fast/deep и
ранней остановки по стадии нет. Для `Response` тот же цикл может
повторяться после failure-backoff 45 с; для `Opaque` — до общего cap 67
проб и 240 с.

**Рекомендация.** Оставить fast 8 (0–7: chunk 8/16/32/64, seqovl 1,
badsum gap 20/80, repeats 7) как дешёвый минимум; deep 45 запускать
только для `Opaque`/`Inconclusive` после property-плана и переносимого
рецепта, с отдельным бюджетом 8–12 плеч или 20–30 с. Добавить
early-stop: 4 плеча без `APPLIED` — стоп; 4 плеча с `APPLIED` без TLS —
стоп; `Handshake` без HTTP — volume, не ещё 40 плеч. Не параллелить
TLS-пробы к одному SNI (Wiki `DPI/tspu-false-blocks-june-2026`).

**Проверка.** Стенд S2–S5: сравнить текущий 49, fast 8 и fast 8 + deep
8–12 по `fallback_arms`, `probes`, `time_to_first_plan`, `APPLIED`, TLS
и полному HTTP. Fast 8 не должен терять успешные сценарии; deep
допускается не более чем в одном; S6/S7/S12 — 0 fallback.

**Состояние 10 декабря.** В этом цикле сужение лестницы не реализовано:
изменение затрагивает порядок успешных сценариев и требует отдельного
стенда S2–S5. Находка остаётся открытой с решением «сузить».

<a id="ev-cls-18"></a>

### CLS-18 · Сборка, развёртывание и A/B матрицы 10 декабря

Связано с [DISC-VERDICT-FALLBACK](findings.md#disc-verdict-fallback),
[DISC-PROPS-GATE](findings.md#disc-props-gate),
[DISC-CLUSTER-REUSE](findings.md#disc-cluster-reuse) и
[TLS-HTTP-STATUS](findings.md#tls-http-status).

**Сборка.** Исходный код `audit-fixes-20261210` перебазирован на
`origin/main` `3a23e8d`; release `r2o-20261210-audit`. Кросс-сборка
aarch64-unknown-linux-musl, затем `zig objcopy --strip-all` для datapath.
Controller 9 033 720 байт, SHA-256
`24721083511a96767c04a877d014658c59d309f5df56c4cc7b1d903650db3e71`;
datapath 1 853 160 байт, SHA-256
`58395dac09d211a5ce848da2d72ecf15a4913f80e83c3dcdc9dc1de0d576e5ca`.
Оба файла заменены на роутере поверх существующих с сохранением inode;
копии исходников — `E:\r2o-work\router-backup\audit-20261210-173715`,
временные файлы `/tmp` удалены. На роутере обе программы сообщают
`release=r2o-20261210-audit wire=48`.

**Тесты на aarch64.** `tests::content_bypass_gate_rejects_terminal_verdicts`,
`tests::direct_http_proof_requires_a_complete_response_for_the_measured_endpoint`,
`tests::partial_finish_retry_matches_donor`,
`groups::tests::cluster_scopes_group_votes_and_zero_is_wildcard`,
`r2o_fallback::tests::fallback_plans_match_donor`,
`r2o_fallback::tests::fallback_queue_batches_and_tried_hashes_match_donor` —
все прошли.

**Метод A/B.** Один и тот же стенд, одна браузерная матрица, чистый
контекст на каждый ресурс. Каталог очищен один раз перед каждой серией;
между тремя прогонами опыт накапливался. Базовая серия — текущий релиз
`r2o-20261210-1158-45b2018-48542280020`, новая — `r2o-20261210-audit`.
Каждый прогон: 12 страниц, затем отдельный YouTube-сценарий с первым
кадром и 12 с воспроизведения.

**Результаты, строгий критерий загрузки.**

| Ресурс | База | Новый | Время база → новый |
|---|---|---|---|
| youtube.com | 2/3 | 3/3 | 13,4 → 3,8 с |
| YouTube video (кадр + 12 с) | 1/3 | 2/3 | — → 2,3/3,6 с* |
| discord.com UI | 3/3 | 3/3 | 2,8 → 2,7 с |
| x.com | 0/3 | 0/3 | внешний 403 |
| rutracker.org | 3/3 | 2/3 | 8,4 → 11,4 с** |
| rutor.info | 3/3 | 2/3 | 2,3 → 11,4 с** |
| rutor.is | 3/3 | 3/3 | 2,1 → 2,8 с |
| linkedin.com | 2/3 | 3/3 | 11,9 → 15,8 с** |
| nnmclub.to | 3/3 | 3/3 | 2,5 → 8,6 с** |
| ntc.party | 0/3 | 0/3 | внешний reset/timeout |
| dpi-checker.vercel.app | 3/3 | 3/3 | 1,8 → 2,0 с |
| Instagram login | 3/3 | 2/3 | 2,6 → 11,8 с** |
| Facebook login | 3/3 | 3/3 | 2,7 → 2,7 с |

\* Холодный прогон 1 не дождался видео за 30 с; в прогонах 2 и 3
первый кадр появился, воспроизведение продвинулось на 12,0 с,
`readyState=4`, `paused=false`. Требование «не менее 2 из 3» выполнено.

\** Прогон 2 дал одновременные 30-секундные тайм-ауты Rutracker,
Rutor.info и Instagram, а LinkedIn и NNM-Club в нём открывались 21–23 с;
прогоны 1 и 3 для этих ресурсов заняли 1,9–2,7 с. Это внешнее
замедление стенда, а не отдельный отказ конкретного ресурса.

**Discovery.** За три холодных прогона: probes 691 → 390 (−44 %),
targets 71 → 89, bindings 71 → 89, plans 9 → 6. Первый прогон новой
серии начался с 0 probes / 3 targets, как и базовая. Рост числа
targets отражает больше обнаруженных привязок, а не дополнительные
пробы.

**После перезапуска R2O.** Первый контрольный прогон: YouTube отдал
HTTP 200 и заголовок, но извлечение текста вернуло 0 символов; NNM-Club
и Instagram получили reset/timeout. Повторный прогон без перезапуска:
YouTube, YouTube video (первый кадр и 12 с), Discord UI, Rutracker,
Rutor.info, Rutor.is, LinkedIn, NNM-Club, DPI-CHECKER, Instagram и
Facebook открываются. x.com — внешний 403, ntc.party — reset/timeout.
Discord voice/stream не проверены: нужна авторизованная сессия,
которую стенд не предоставляет.

**Ресурсы.** После серии RSS: datapath 9,4 МБ, controller 9,6 МБ,
telegram 8,9 МБ, panel 6,0 МБ, manager 4,0 МБ; сумма 40,2 МБ против
40,2 МБ до серии (+0,03 %). `MemAvailable` 332 МБ, load average 0,26,
CPU 4 %, очередь NFQUEUE без drops и pressure. Размер controller вырос
с 8 806 624 до 9 033 720 байт (+2,6 %); datapath после strip уменьшился
с 2 407 992 до 1 853 160 байт (−23 %, без функциональных изменений
datapath).

**Ограничения.** x.com и ntc.party недоступны на обоих плечах A/B и
считаются внешними; CAPTCHA и авторизация не обходились. Discord
voice/stream и полный HTTP 403 в candidate path остаются открытыми.

<a id="ev-cls-19"></a>

### CLS-19 · Обновление каталога без очистки: старый cluster_id

Связано с [DISC-CLUSTER-MIGRATION](findings.md#disc-cluster-migration)
и [DISC-CLUSTER-REUSE](findings.md#disc-cluster-reuse).

**Причина.** `40b5904` заменил форму в `cluster_id_for_endpoint` на
базовую TCP-форму. Каталог, записанный раньше, хранит ID, вычисленный
по raw-форме 11/12/13. `groups::restore` пересобирает группы из
наблюдений, но `cluster_id` наблюдения не пересчитывает; новая цель
считает другой ID и `GroupKey::fits` не находит группу.

**Исправление.** В `GroupKey` добавлено необязательное
`cluster_id_legacy`; новые цели заполняют его старым ID только для
контекстных форм 8–13. `GroupKey::cluster_fits` принимает старый ID
только при совпадении подсети и профиля; `0` в legacy не является
wildcard. Формат JSON остаётся совместимым: поле пропускается при нуле.

**Юнит-проверки на aarch64.** `catalog::legacy_cluster_id_bridges_old_context_records_without_cross_subnet_leak`
и `catalog::restored_old_cluster_group_matches_same_subnet_but_not_neighbour`
прошли; все 10 `groups::tests` прошли. Для
`173.194.160.161:443`, TLS, shape 11, profile 2: старый ID
`1556848046`, новый `1958525164`; соседняя подсеть
`173.194.161.161` не совпадает.

**Живая проверка без очистки.** В реальный каталог добавлены три
наблюдения `a/b/c.example.org` с планом из существующего box и старым
ID `1556848046`; контроллер заменён, каталог не очищался. После
загрузки `knowledge.groups` содержит одну группу `example.org` с
`evidence_count=3` и тремя evidence; до загрузки в реальном каталоге
групп было 0. После проверки возвращён исходный реальный каталог.
Синтетический каталог и статус сохранены в
`E:\r2o-work\cluster-synthetic.json` и
`E:\r2o-work\cluster-after-load.json`.

**Матрица.** Три холодных прогона на этой сборке: YouTube home 3/3,
YouTube video 2/3 (первый кадр и 12 с в успешных), Discord UI 2/3,
Facebook 3/3, DPI-CHECKER 3/3; Rutracker 1/3 и LinkedIn 1/3 совпали
с внешними тайм-аутами в те же прогоны. Свежий каталог не содержит
групп, поэтому матрица не проверяет сам мост; его проверяют юнит и
живая загрузка выше.

**Финальная сборка.** `r2o-20261211-cluster`: controller 9 034 632
байта, SHA-256 `26300f90db8a176af3cdc09b7684d6f2d55d37a1b8ff15cf6973c768c3c4895d`;
datapath после strip 1 853 304 байта, SHA-256
`8fd425abee8823bce98647e81bf541c517f74c85b62d01c6bb49304d38997455`.
Оба файла заменены поверх существующих, резервная копия —
`E:\r2o-work\router-backup\audit-20261211-004117`; версии и wire
совпадают, панель работает. После перезапуска два контрольных прогона
попали в внешнюю деградацию: 30-секундные тайм-ауты YouTube, Discord,
Rutracker, Rutor, NNM-Club и Facebook при работающих LinkedIn,
DPI-CHECKER и части Instagram/Facebook; YouTube video во втором
прогоне прошёл с первым кадром и 12 с. CPU 2 %, RSS 39,8 МБ,
`MemAvailable` 338 МБ, NFQUEUE без drops — ресурсного отказа нет.
Поскольку мост затрагивает только сопоставление старого ID и в свежем
каталоге групп нет, эти тайм-ауты не приписываются изменению.

<a id="ev-cls-20"></a>

### CLS-20 · Лишняя копия наблюдений при сохранении каталога

Связано с [DISC-CATALOG-COPY](findings.md#disc-catalog-copy).

**Факт по коду.** `Catalog::write_json_at` клонирует весь
`domain_state` (`catalog.rs:808`), затем `groups::rebuild` клонирует
`state.observations` (`groups.rs:338-367`). Вторая копия нужна только
из-за заимствования `state` при обходе наблюдений и мутации групп.

**Исправление.** `rebuild` берёт `observations`, `groups` и `frozen`
как отдельные поля и вызывает `votes_in`/`latest_vote_in`/
`failures_in`/`add_group_in`. Формат JSON и атомарная запись не
меняются. Все 10 `groups::tests` и новые тесты проходят на aarch64.

**Замер aarch64.** Пример `catalog_save_bench` заполняет 256
наблюдений и сериализует их 200 раз, считая выделения глобальным
аллокатором. База: 92 360 624 выделенных байта, 6,01/6,06/5,97 с,
`VmHWM` 824 KiB. После: 84 037 024 байта (−9 %), 5,85/5,77/5,78 с
(−3…4 %), `VmHWM` 820 KiB. Пик дополнительной живой памяти в обоих
случаях 501 634 байта: вторая копия не определяет пик на aarch64,
но снижает общий объём выделений и время записи. MIPSEL QEMU в
окружении недоступен; замер на MIPSEL не выполнялся.

<a id="ev-cls-21"></a>

### CLS-21 · Сводная сборка 11 декабря и внешняя деградация

**Сборка.** `r2o-20261211-audit2`: controller 9 035 464 байта,
SHA-256 `013efaaa9411289e945fb796b8abcfbcba698a41fd93b87199d4a097bccccbbe`;
datapath после strip 1 853 176 байт, SHA-256
`37bab4966f2c72a4d89022ecc8d72c278dad2f7e103ea10d5f831246608a4355`.
Оба файла заменены поверх существующих, резервная копия —
`E:\r2o-work\router-backup\audit-20261211-081423`; версии и wire
совпадают. В сборку входят мост старого cluster_id, сохранение групп
без копии наблюдений, `LocalAddress` для loopback и различение
`Replied`/`Closed` в hello-ack.

**Матрица 3× (каталог очищен один раз).** YouTube home 1/3,
YouTube video 1/3, Discord UI 0/3, Rutracker 0/3, DPI-CHECKER 1/3,
Rutor.info 3/3, NNM-Club 3/3, Instagram 3/3, Facebook 2/3,
LinkedIn 2/3, Rutor.is 1/3, x.com 0/3, ntc.party 0/3. Одновременные
30-секундные тайм-ауты задели ресурсы, которые проходили на этой же
сборке и на предыдущих; CPU 3 %, RSS 38,7 МБ, `MemAvailable` 337 МБ,
NFQUEUE без drops. Матрица считается искажённой внешней
деградацией и не используется как доказательство регрессии.

**После перезапуска R2O.** YouTube home, Discord UI, Rutracker,
Rutor.info, LinkedIn, Instagram, Facebook и YouTube video (первый
кадр и 12 с) прошли; Rutor.is, NNM-Club, DPI-CHECKER, x.com и
ntc.party получили тайм-ауты. Медленные ответы 22–23 с у Rutracker,
Rutor.info, LinkedIn, Facebook и Discord UI подтверждают внешнее
замедление, а не отказ классификатора.

**Тесты.** `response::hello_ack_transport_tests` — 3/3,
`classify::hello_ack_tests` — 2/2,
`classify::raw_connect_fallback_tests::loopback_and_unspecified_targets_are_local_address`
— 1/1, `groups::tests` — 10/10. Все на aarch64.

<a id="ev-cls-22"></a>

### CLS-22 · Candidate path 4xx/5xx: сборка и матрица 11 декабря

Связано с [TLS-HTTP-STATUS](findings.md#tls-http-status) и
[CLS-02](#ev-cls-02).

**Сборка.** `r2o-20261211-http`: controller 9 035 592 байта,
SHA-256 `6c5e96c77c2172f50053526eed820db08de49ffe79c2c7d04d78d19da7c8a8e2`;
datapath после strip 1 853 160 байт, SHA-256
`bb1f2e02ac753994dfb62a41a00402ec226c6cd67a4aebc28b7b21d7a12c11b1`.
Оба файла заменены поверх существующих, резервная копия —
`E:\r2o-work\router-backup\audit-20261211-084722`; версии и wire
совпадают, панель работает.

**Матрица 3× (каталог очищен один раз).** YouTube home 2/3,
YouTube video 2/3 (первый кадр и 12 с в успешных), Discord UI 2/3,
LinkedIn 3/3, NNM-Club 3/3, Instagram 3/3, Rutor.info 2/3,
Rutor.is 2/3, Facebook 1/3, Rutracker 0/3, DPI-CHECKER 1/3,
x.com 0/3, ntc.party 0/3. Rutracker 0/3 и DPI-CHECKER 1/3 уже
наблюдались на предыдущей сборке в том же внешнем окне; изменение
их не затрагивает. Новых отказов относительно `audit2` нет.

**После перезапуска R2O.** YouTube home, YouTube video (первый кадр
и 12 с), Discord UI, DPI-CHECKER, Rutor.info, Rutor.is, LinkedIn,
NNM-Club и Instagram прошли; Rutracker, Facebook, x.com и ntc.party
получили внешние тайм-ауты. Discord UI открывался 23 с, LinkedIn —
22 с, что подтверждает внешнее замедление.

**Тесты.** Все 69 `fetch::tests` прошли на aarch64, включая
`complete_4xx_is_protocol_response_not_application` (403 →
`ProtocolResponse`, `NotMeasured`) и тест повторного бюджета,
переведённый на 200.

<a id="ev-cls-23"></a>

### CLS-23 · Address-response: кандидат и откат по A/B

Связано с [TLS-ADDRESS-RESPONSE](findings.md#tls-address-response).

**Кандидат.** `ClassifyResult::address_response` выставлялся только в
ветке `!control_ok` + `ClientHelloAck::Acked`;
`r2o_discovery_address_failure` считал адресным отказом `Address` и
только такой `Response`, после чего срабатывал существующий
`dead_addresses`/address switch. Name-specific `Response` не
помечал endpoint мёртвым.

**Тесты.** `classify::hello_ack_tests` — 2/2,
`tests::address_failure_only_for_address_and_address_response` — 1/1
на aarch64. Сборка `r2o-20261211-p14`: controller SHA-256
`419bf0d3d2b7a498d0ba827bed380d929328f55689d2fd505049046562eaab15`,
datapath SHA-256
`a422dcd2754d1b6dc88c696c15af9ab42626f9b11e37dd450b91eddf0660a11a`.

**A/B в одном окне, каталог очищался перед каждой серией.**

| Ресурс | P0-2 (`audit2`) | P1-4 |
|---|---|---|
| YouTube home | 2/3 | 3/3 |
| YouTube video | 1/3 | 3/3 |
| Discord UI | 2/3 | 1/3 |
| Rutracker | 0/3 | 1/3 |
| Rutor.info | 2/3 | 1/3 |
| Rutor.is | 1/3 | 0/3 |
| LinkedIn | 3/3 | 1/3 |
| NNM-Club | 2/3 | 2/3 |
| DPI-CHECKER | 1/3 | 1/3 |
| Instagram | 3/3 | 3/3 |
| Facebook | 3/3 | 1/3 |

Кандидат улучшил YouTube, но ухудшил Discord, LinkedIn, Facebook и
Rutor. По правилу «при ухудшении откатывай» изменение не
опубликовано; патч сохранён в
`E:\r2o-work\p14-address-response-20261211.patch`. Роутер возвращён
на сборку P0-2 `r2o-20261211-audit2` (controller `013efaaa…ccbbe`,
datapath `37bab496…8a4355`). Находка остаётся открытой: нужен
признак, который не задевает name-specific ответы и не ухудшает
LinkedIn/Facebook/Discord.

<a id="ev-cls-36"></a>

### CLS-36 · IPv6 preference after restart

Связано с [DISC-IPV6-PREFERENCE](findings.md#disc-ipv6-preference).

**Симптом.** После перезапуска R2O браузерные Instagram, Facebook и
Rutracker не завершили загрузку: Instagram/Facebook показали
`ERR_CONNECTION_RESET` (174 символа), Rutracker получил 11 718 символов,
но `domcontentloaded` не наступил за 30 с. В холодной зачётной p06r
Instagram дал 1/3, Facebook — 0/3; в тёплой p06r — 2/3 и 3/3. Это
зависимость от выбора семейства и тайминга Happy Eyeballs, а не от
IPv4-плана.

**Проверка.** `nslookup` возвращает AAAA для всех трёх имён. `curl -4`
к Instagram, Facebook и Rutracker — **200** (0,70/0,64/19,73 с); обычный
`curl` (предпочитает IPv6) получает reset через ~19,2 с. Браузер с
`--disable-ipv6` открыл Instagram (200, 2,8 с, 914 символов), Facebook
(200, 2,3 с, 689 символов) и Rutracker (200, 21,5 с, 11 718 символов).
В каталоге `www.instagram.com` и
`www.facebook.com` имеют только IPv4-привязки; IPv6-привязки для них не
сохранены.

**Вывод.** После перезапуска это не отказ IPv4-плана R2O и не CAPTCHA:
браузер уходит в AAAA, где нет подтверждённого IPv6-пути, и получает
reset до IPv4-fallback. Применено явное предпочтение IPv4 на DNS-прокси
роутера: `dnsproxy.global.ipv6_disabled=1`, процесс запущен с
`--ipv6-disabled`. AAAA-ответы пустые, A-ответы проходят; Instagram и
Facebook в обычном браузере открылись за 3,4/2,4 с, холодная серия
после очистки дала 3/3 по обоим. Ограничение: IPv6 для LAN-DNS
отключён глобально; R2O-датапат IPv6 остаётся, но браузеры получают
только A. Обратимость: `uci set dnsproxy.global.ipv6_disabled=0;
uci commit dnsproxy; /etc/init.d/dnsproxy restart`. Отдельное обучение
IPv6-привязок остаётся опцией. Чеклист общей проверки p06s:
[ipv4-preference-verification-2026-12-12.md](ipv4-preference-verification-2026-12-12.md).

**Keenetic и общий p06s.** Проверенный DNS-путь — OpenWrt-only: он
использует пакет `dnsproxy` и UCI. В `main` добавлен общий
`R2O_IPV4_PREFERENCE=1`: ранний preflight отбрасывает IPv6 SYN при
A-ответе, одинаково для OpenWrt и Keenetic. На стенде сам drop не
подтверждён: у ПК и роутера нет глобального IPv6 (только ULA/fe80),
поэтому прототип не был зачтён. На Keenetic R2O-адаптер `SystemNdm`
поддерживает только IPv4 (`supports_address` для IPv6 = false) и
публикует A через `ndmc ip host`; глобального AAAA-фильтра в R2O нет.
Подавляет ли NDM AAAA для статической A-записи, зависит от прошивки;
это не проверено на KN-1910/KN-3810. Для Keenetic нужен полевой тест
`ndmc ip host` + `nslookup -type=AAAA` либо отдельная NDM-политика —
по чеклисту p06s.

<a id="ev-cls-35"></a>

### CLS-35 · Policy DNS endpoint divergence

Связано с [DISC-DNS-ENDPOINT](findings.md#disc-dns-endpoint).

**Источник.** Повторная проверка `ntc.party` и `forum.ru-board.com` после
p06q и приложенная диагностика от 12 декабря.

**Наблюдения.**
- `ntc.party`: Cloudflare DoH (`cloudflare-dns.com`) и hackertarget DNS
  отдают `130.255.77.28`; Cloudflare Gateway DoH — `143.20.64.192`.
  С PC через R2O `curl --resolve ntc.party:443:130.255.77.28` дал
  **200**, TLS 0,233 с, всего 0,399 с; с `143.20.64.192` —
  `Recv failure: Connection was reset` через 19,29 с. TCP-план не
  исправляет адрес: клиент идёт не на тот сервер.
- В каталоге p06q уже есть проверенная привязка `ntc.party` →
  `130.255.77.28:443`, level 2, `verified_by=1`, план
  `0d669b34...`. Это готовый источник endpoint для локального pin.
- Приложенная диагностика (64 события) содержит только обезличенные
  записи: `target`, `ip` и `plan_id` пусты; `router_at_download.live_snapshot`
  только ссылается на файл 52 702 байта. Точный plan text для
  `ntc.party`/`forum.ru-board.com` из неё не извлекается.
- `forum.ru-board.com`: A `94.156.128.52`. С PC и с роутера default,
  TLS 1.2 и HTTP/1.1 сбрасываются за ~0,14 с; внешний hackertarget
  HTTPS получает 200 `nginx/1.18.0`. Адрес `94.156.128.44` принадлежит
  `forall.ru-board.com` (сертификат `CN=forall.ru-board.com`) и отдаёт
  страницу-перенаправление, а не форум. Это не «мало плеч»: блок на
  TLS/по IP, описанный Wiki как июньский триггер «Siberian»
  ([разбор](https://mokfhecelh.zapret.moe/DPI/tspu-false-blocks-june-2026.md),
  [пост](https://mokfhecelh.zapret.moe/DPI/post-pochemu-legli-ru-sajty-iyun-2026.md)).
- p06q: после `срок семейной проверки истёк` запускается полный
  classifier, перебор доходит до 49 плеч, но для `forum.ru-board.com`
  фиксирует `TLS-рукопожатие не завершилось: Resource temporarily
  unavailable (os error 11)`; ServerHello нет, кандидат не сохранён.

**Что изменено в p06q.** Для цели без выразимого плана запасной перебор
расширен с 16 до 49 плеч, а тайм-аут быстрой семейной пробы больше не
ждёт отдельного доказательства и запускает полный classifier. Выбор
плана для уже успешных целей не меняется: глубокие плечи проверяются
только после того, как обычные и семейные кандидаты не дали ответа.

**Статус.** `DISC-DNS-ENDPOINT` открыта. Нужен generic локальный pin
только для проверенных именных привязок с одним endpoint и с проверкой,
что DNS-ответ не работает, а endpoint работает, либо allow в Cloudflare
Gateway. Пиннинг всех привязок без такой проверки опасен для CDN и не
предлагается. `forum.ru-board.com` требует смены TLS-отпечатка,
HTTP/2 или TLS 1.2 на стороне сервера либо другого IP; TCP-плечи R2O
этого не заменяют.

**Сборка p06q.** controller 9 087 736 байт, SHA-256
`9edf345a23d09009528636c569133bdfe1d12d2477627c96586aa3e1284bedd0`;
datapath 1 853 112 байт, SHA-256
`620826bc663c08412d475fcc7c13e64ce4c6a39aa4bdcb3b9d681db5331be01e`.
Release `r2o-20261212-p06q`, wire 48, служба работает. Тесты
`r2o-controller` bin на aarch64: **583 passed, 0 failed, 6 ignored**;
отдельный lib-фильтр `fallback`, включая глубокий перебор: **45 passed,
0 failed**.

**CI p06q.** Прогон `48953025495` для `e5ffec1`: все job завершены
успешно, включая `check`, `Рабочее пространство Rust`, Chrome,
AddressSanitizer, NFQUEUE, cross-check и все ABI-сборки. Отдельного
повторного запуска не потребовалось.

**Чистая серия p06q.** Каталог очищался штатным `clear-found` (57 байт,
`boxes:[]`) перед серией; между прогонами опыт накапливался. Первый
запуск серии был прерван зависанием тестового драйвера на шаге матрицы
(не продукта); драйвер получил тайм-аут, каталог очищен повторно, зачётная
серия выполнена с чистого старта.

| Ресурс | Прогон 1 | Прогон 2 | Прогон 3 | Итог |
|---|---|---|---|---|
| YouTube home | pass | pass | pass | 3/3 |
| YouTube video | pass | pass | pass | 3/3 |
| Discord UI | pass | pass | pass | 3/3 |
| Discord voice/stream | auth | auth | auth | нужна сессия |
| x.com | pass | pass | pass | 3/3 |
| Rutracker | pass | pass | fail | 2/3 |
| Rutor.info | pass | pass | pass | 3/3 |
| Rutor.is | pass | pass | pass | 3/3 |
| LinkedIn | pass | pass | pass | 3/3 |
| NNM-Club | pass | pass | pass | 3/3 |
| ntc.party | fail | fail | fail | 0/3, DNS-политика |
| DPI-CHECKER | pass | pass | pass | 3/3 |
| Instagram login | fail | pass | pass | 2/3 |
| Facebook login | pass | pass | pass | 3/3 |

`Rutracker` в третьем прогоне и `Instagram` в первом упёрлись в
30-секундные тайм-ауты браузера; `Facebook` во втором прогоне открылся
за 29,9 с, поэтому среднее по нему велико. `ntc.party` во всех прогонах
не получил страницу за 30 с: клиент идёт на policy-адрес Gateway, а не
на проверенный endpoint. Discord voice/stream требует авторизованной
сессии и в автоматической матрице не проверяется.

**Стоимость p06q.** Пробы по прогонам: 1264/1643/1969; цели и привязки:
126/159/177; планы: 9/10/10; максимум CPU: 32/80/66 %; минимум
доступной памяти: 329/323/323 МБ. Среднее время успешных открытий:
YouTube home 2,64 с, Discord UI 2,85 с, x.com 2,00 с, Rutracker 21,69 с,
Rutor.info 1,96 с, Rutor.is 1,99 с, LinkedIn 1,90 с, NNM-Club 2,10 с,
DPI-CHECKER 1,79 с, Instagram 3,40 с, Facebook 17,98 с. В p06l те же
прогоны стоили 328/788/1063 пробы при 107/141/171 цели. Первый холодный
прогон p06q дороже по пробам (1264 против 328); это цена полного
перебора и более широкого холодного фона. Нового подтверждённого
обязательного ресурса полный перебор не дал, `ntc.party` остаётся
DNS-политикой; deep-режим откатан в p06r (ниже).

**После перезапуска R2O (p06q).** Служба перезапущена через
`S99r2o restart`, release `r2o-20261212-p06q`, wire 48. Браузер после
перезапуска: Discord UI — 200 за 3,3 с (2244 символа); YouTube video —
200, первый кадр и 12,0 с стабильного воспроизведения; YouTube home —
200 за 2,2 с; x.com — 200 за 2,0 с; Rutor.info — 200 за 2,2 с;
Rutor.is — 200 за 21,3 с; LinkedIn — 200 за 1,9 с; NNM-Club — 200 за
31,0 с; DPI-CHECKER — 200 за 1,8 с. Rutracker не завершил
`domcontentloaded` за 30 с, но получил 11 718 символов страницы;
Instagram и Facebook показали `ERR_CONNECTION_RESET` (174 символа).
Одновременные curl-проверки к YouTube, Rutracker, LinkedIn, Instagram,
Facebook и ntc.party дали reset через ~19,2 с, а Discord, x.com, Rutor,
NNM и DPI — 200. Для Instagram, Facebook и Rutracker это IPv6-
предпочтение: `curl -4` к тем же именам дал 200 (0,70/0,64/19,73 с),
а браузер с `--disable-ipv6` открыл Instagram и Facebook; см. CLS-36.
В холодной серии на той же сборке Facebook дал 3/3, Instagram — 2/3,
Rutracker — 2/3; результаты зависят от выбора семейства и тайминга
Happy Eyeballs. `ntc.party` после перезапуска не проверялся браузером
из-за зависания драйвера на policy-DNS; curl с policy-адресом — reset
через 19,3 с.

**Откат p06r.** По результату `DISC-FALLBACK-COST` deep-режим с 49
плечами откатан до 16; повторная классификация после тайм-аута быстрой
семейной пробы сохранена. controller 9 087 736 байт, SHA-256
`558652387e6990b8bd9ec976814421f62b7426ab4034bfe36f489aaaa45fa6e0`;
datapath после strip 1 845 424 байта, SHA-256
`88194847be12af48dfb4e670589703f2be0f0462ad45d16f1a989a3eb185b698`.
Release `r2o-20261212-p06r`, wire 48, служба работает. Тесты
`r2o-controller` bin на aarch64: **583 passed, 0 failed, 6 ignored**.

**Тёплое подтверждение p06r.** После холодной попытки с внешними
тайм-аутами `DPI-CHECKER` и Rutracker повторная серия на накопленном
каталоге прошла по правилу 2/3. По решению пользователя `ntc.party` и
`ru-board` в серии не запускались.

| Ресурс | 1 | 2 | 3 | Итог |
|---|---|---|---|---|
| YouTube home | pass | pass | pass | 3/3 |
| YouTube video | pass | pass | pass | 3/3 |
| Discord UI | pass | pass | pass | 3/3 |
| Discord voice/stream | auth | auth | auth | нужна сессия |
| x.com | pass | pass | pass | 3/3 |
| Rutracker | pass | pass | pass | 3/3 |
| Rutor.info | pass | pass | pass | 3/3 |
| Rutor.is | pass | pass | pass | 3/3 |
| LinkedIn | pass | pass | pass | 3/3 |
| NNM-Club | pass | pass | pass | 3/3 |
| DPI-CHECKER | pass | pass | fail | 2/3 |
| Instagram login | pass | pass | fail | 2/3 |
| Facebook login | pass | pass | pass | 3/3 |

**Холодная зачётная серия p06r.** Каталог очищался один раз; три
последовательных прогона без `ntc.party` дали по обязательной матрице
не менее 2/3.

| Ресурс | 1 | 2 | 3 | Итог |
|---|---|---|---|---|
| YouTube home | pass | pass | pass | 3/3 |
| YouTube video | pass | pass | pass | 3/3 |
| Discord UI | pass | pass | pass | 3/3 |
| Discord voice/stream | auth | auth | auth | нужна сессия |
| x.com | pass | pass | fail | 2/3 |
| Rutracker | pass | pass | pass | 3/3 |
| Rutor.info | pass | pass | pass | 3/3 |
| Rutor.is | pass | pass | pass | 3/3 |
| LinkedIn | pass | pass | pass | 3/3 |
| NNM-Club | pass | pass | pass | 3/3 |
| DPI-CHECKER | pass | pass | fail | 2/3 |
| Instagram login | fail | fail | pass | 1/3 |
| Facebook login | fail | fail | fail | 0/3 |

Instagram/Facebook в холодной серии дали 1/3 и 0/3 из-за IPv6 (CLS-36);
для критерия логинов базисом остаётся тёплая серия (2/3 и 3/3), где
IPv4-путь реализовался.

**Стоимость p06r.** Холодная зачётная серия: пробы 1258/1903/2025, цели
126/157/180, планы 5/8/10, CPU max 29/61/75 %, память min 318/323/324 МБ.
В p06q холодная серия дала 1264/1643/1969; стабильного снижения проб
после отката нет (первый p06r cold 865 был одной выборкой). Откат
оставлен потому, что 49 плеч не дали подтверждённого обязательного
ресурса; 16 плеч восстановлены, family timeout fix сохранён.

**Холодная серия с IPv4-предпочтением.** После включения
`dnsproxy.global.ipv6_disabled=1` каталог очищен один раз; выполнены
три прогона без `ntc.party`.

| Ресурс | 1 | 2 | 3 | Итог |
|---|---|---|---|---|
| YouTube home | pass | pass | pass | 3/3 |
| YouTube video | pass | pass | pass | 3/3 |
| Discord UI | pass | pass | pass | 3/3 |
| Discord voice/stream | auth | auth | auth | нужна сессия |
| x.com | pass | pass | pass | 3/3 |
| Rutracker | pass | pass | pass | 3/3 |
| Rutor.info | pass | pass | pass | 3/3 |
| Rutor.is | pass | pass | pass | 3/3 |
| LinkedIn | pass | pass | pass | 3/3 |
| NNM-Club | pass | pass | pass | 3/3 |
| DPI-CHECKER | pass | pass | pass | 3/3 |
| Instagram login | pass | pass | pass | 3/3 |
| Facebook login | pass | pass | pass | 3/3 |

Пробы 819/1362/1588; цели 105/122/134; планы 4/7/9; CPU max
70/79/56 %; память min 327/324/323 МБ. Это зачётная холодная серия
для обязательной матрицы и логинов; предыдущая cold3 без
IPv4-предпочтения остаётся историческим измерением.

**После перезапуска p06r с IPv4-предпочтением.** Служба перезапущена,
`dnsproxy --ipv6-disabled` сохранился. Все проверенные ресурсы: YouTube
home 2,1 с, YouTube video — первый кадр и стабильное воспроизведение,
Discord UI 2,8 с, x.com 2,0 с, Rutracker 21,7 с, Rutor 2,0 с, LinkedIn
2,2 с, NNM 2,1 с, DPI-CHECKER 2,1 с, Instagram 5,3 с, Facebook 2,3 с.
Проб 410, целей 147, планов 8.

**После перезапуска p06r (до IPv4-предпочтения).** Служба перезапущена,
release `r2o-20261212-p06r`, wire 48. Браузер: YouTube home — 200 за 2,8 с;
YouTube video — 200, первый кадр и стабильное воспроизведение; Discord
UI — 200 за 3,7 с; x.com — 200 за 2,0 с; Rutracker — 200 за 21,7 с;
Rutor.info/Rutor.is — 200 за 2,0 с; LinkedIn — 200 за 1,9 с; NNM-Club —
200 за 2,1 с; Facebook — 200 за 2,3 с. DPI-CHECKER не открылся за 21,4 с
(210 символов), Instagram — за 30 с (174 символа). Для Instagram это
подтверждённое IPv6-предпочтение (CLS-36); DPI-CHECKER доступен по
`curl` (200 за 0,2 с), но браузер упирается в `ERR_CONNECTION_TIMED_OUT`.
Проб после перезапуска — 367.

<a id="ev-cls-34"></a>

### CLS-34 · Молчание нейтрального ACK не отменяет подбор

Связано с [DISC-SAVED-ADDRESS-SILENT](findings.md#disc-saved-address-silent).

**Источник.** Проверка `ntc.party` и `forum.ru-board.com` по tcpdump,
DNS и Wiki после сообщения о том, что они должны открываться как YouTube
и Rutor.

**Наблюдения.**
- `ntc.party`: Cloudflare Gateway DoH возвращает `143.20.64.192`
  (TTL 60), авторитетный `ns1.dnsowl.com` — `130.255.77.28` и
  `2a02:e00:ffec:4b8::1`. `curl --resolve ntc.party:443:130.255.77.28`
  даёт **200 за 0,59 с**. tcpdump на policy-адресе: SYN, SYN-ACK,
  ClientHello повторяется, сервер не подтверждает данные; это ответ
  DNS-политики Cloudflare Gateway, а не срез TCP на реальном сервере.
- `ru-board.ru`: авторитетные NS — `ns1.snparking.ru`/`ns2.snparking.ru`,
  A-записи `91.195.240.126/135` (Sedo parking). Домен припаркован;
  SYN на parking-адреса не получает SYN-ACK. Реальная площадка —
  `forum.ru-board.com` (`94.156.128.52`): TCP-рукопожатие проходит,
  ClientHello повторяется без ответа, то есть `TCP_OK + TLS_FAILED`.
- Wiki: [«Как ТСПУ ломает легитимные сайты»](https://mokfhecelh.zapret.moe/DPI/tspu-false-blocks-june-2026.md)
  описывает июньский триггер «Siberian» (подсеть + TLS-отпечаток +
  параллельные сессии) и фиксы Firefox/uTLS, HTTP/2 и TLS 1.2;
  [«Почему легли ру-сайты»](https://mokfhecelh.zapret.moe/DPI/post-pochemu-legli-ru-sajty-iyun-2026.md)
  подтверждает, что это ложная блокировка хостинга, а не реестр.

**Решение.** В `r2o_saved_address_recheck` результат `Silent` больше не
возвращает пустой исход: после молчания нейтрального ACK запускается
полный `runner_without_address_recheck`. Если план не найден,
`address_failure` выставляется после подбора, и адрес попадает в
карантин. Если план найден, привязка сохраняется и адрес очищается.
Это не привязка к домену: проверяются те же планы, что и для остальных
целей.

**Проверка.** После p06n в журнале для `ntc.party` появились
`кандидат для ntc.party` и семейная проба, вместо прежнего
`триггерные пробы не запускались`. Для `forum.ru-board.com` подбор
запускается, но TCP-план не даёт ServerHello: блок выше TCP, поэтому
остаётся ограничение Wiki (Firefox/HTTP2/TLS 1.2 или другой IP).
`ntc.party` с policy-адреса не открывается, потому что клиент получает
неверный IP; с авторитетного адреса он открывается.

**Сборка p06n.** controller 9 087 608 байт, SHA-256
`d9c7db8da4921d2d3f7b92be98d4fca26a6434ac3df0e17799219476506da867`;
datapath 1 853 112 байт, SHA-256
`fa53ff16e12afba7e1d469de70031deaaa36f7b6108e749b6db628066b1de711`.
Контроллер и датапат пересобраны вместе: первый запуск только
контроллера дал несовместимую версию wire, после совместной сборки
служба работает. Тесты `r2o-controller` bin: 582 passed, 0 failed,
6 ignored.

**Ограничение.** `ntc.party` требует разрешения в Cloudflare Gateway
(или другого DNS-ответа); `ru-board.ru` — припаркованный домен, его
нужно заменить на актуальный `forum.ru-board.com`. Для `forum.ru-board.com`
TCP-десинк не меняет TLS-отпечаток; по Wiki нужен Firefox/uTLS,
HTTP/2 или TLS 1.2 на стороне сервера. Это оставлено открытым, чтобы не
подменять политику DNS и не выдавать чужие TLS-отпечатки за R2O.

<a id="ev-cls-33"></a>

### CLS-33 · Российские домены без лишнего подбора

Связано с [DISC-RU-DIRECT](findings.md#disc-ru-direct).

**Проблема.** На p06d в каталоге накопились привязки российских сервисов
(`yandex.ru`, `vkpns.rustore.ru`, `mobileproxy.passport.yandex.net` и другие)
с одним и тем же pad64-планом. Первый SYN ставил временную пробу до SNI,
а сохранённая привязка применяла обход к домену, который открывался
напрямую. Для `yandex.net` не срабатывало даже правило `.ru/.рф`.

**Решение.** Добавлен штатный источник `ru-cidr` (агрегированные IPv4
страны из ipverse) в обновление списков. Контроллер загружает его из
`state/lists/ru-cidr.txt` и перечитывает при изменении файла не чаще раза
в 30 секунд, поэтому кнопка обновления применяется без перезапуска R2O.
Для российского хоста или адреса SYN-проба не ставится, сохранённые
именные и групповые планы не выбираются, а Discovery сначала проверяет
прямой HTTPS. Если прямой HTTPS сломан, обычный запасной поиск остаётся
доступен.

**Проверка.** На p06k кнопка «Обновить базу IP» вернула 202 и загрузила
`ru-cidr` без перезапуска R2O: `ru_cidr_ready=true`, 8701 диапазон,
`fetched_at=1797028510`, состояние команды `running → done`. На p06l
добавлена проверка имени до SYN: для `dzen.ru` и
`sso.passport.yandex.ru` в журнале появилось `РФ-хост ... открывается
напрямую`, для адресов 5.255.255.77, 95.163.218.220, 93.158.134.144,
90.156.232.47 и 213.180.193.115 — `российская сеть, временная
endpoint-проба не ставится`. Строк `временная endpoint-проба #` для них
нет. После проверки `yandex.ru` (200 за 0,32 с), `vkpns.rustore.ru`
(444 за 0,07 с), `mobileproxy.passport.yandex.net` (404 за 0,09 с) и
`dzen.ru` (200 за 0,14 с) число привязок российских целей в каталоге
осталось 44: новых не добавилось. Сохранённые привязки игнорируются при
выборе SYN и в Discovery.

**Тесты.** `r2o-controller` bin: 582 passed, 0 failed, 6 ignored на
aarch64. HTTP-тесты панели: 33 passed, 2 failed из-за среды роутера
(отсутствие фикстуры обновлятора и тайминг проверки Telegram); новый
тест маршрута `lists-refresh` проходит. Одиночный регрессионный прогон
p06k дал 10/13: `nnmclub.to`, `ntc.party` и `dpi-checker.vercel.app`
упали по внешним тайм-аутам/сбросам. Повторный прогон p06l после
стабилизации сети прошёл все обязательные ресурсы, включая
`nnmclub.to` и `dpi-checker.vercel.app`; `ntc.party` дал внешний сброс,
Discord voice/stream — `auth_required`. Сбои p06k были внешними и не
связаны с `ru-cidr`. Финальная чистая серия p06l описана ниже.

**Сборка p06l.** controller 9 087 904 байта, SHA-256
`c4801bc0258b98dea933da1d31a98ba66020509b9fca0e3903c7ac9f0bb1267d`;
datapath после strip 1 853 560 байт, SHA-256
`7983de63bfeb2974b1ee983bac2958f85172f9281719559c0ed043cc536c43f1`.
Панель и Telegram в выпуске — applet-ссылки на controller; отдельные
бинарники не подменяют общий inode.

**Панель p06m.** Чтобы уложиться в предел mipsel-панели 1 100 000 байт,
карточка базы IP сжата: остались заголовок, кнопка и спиннер внутри
кнопки. controller 9 087 544 байта, SHA-256
`33fc9cfc8d61c10ba3b515c1332c2f93d58f5729e297f538ff515cf2a342c029`;
datapath 1 853 112 байт, SHA-256
`7b27a234035fa2864478fe89dcbd13fec05e4494f182502f14d84fbdf7a12cf6`.
Discovery-код не менялся. В браузере проверено: до нажатия кнопка
активна и спиннер скрыт; во время обновления кнопка заблокирована,
спиннер виден; после завершения кнопка снова активна, спиннер скрыт.

**CI.** Прогон `#1445` подтвердил, что компактная mipsel-панель проходит
лимит 1 100 000 байт. Единственный содержательный сбой — шаг
`Проверить подбор TLS с LAN-клиента`: синтетический TEST-NET после
зонального выбора стал не-Google и получил pad64 вместо fake-badsum.
Коммит `b63080c` помечает TEST-NET как Google в тестовом стенде, не меняя
production-код. Прогон `#1446` для `b63080c`: шаг
`Сценарии и проверки установки` — **success**, Geneva-тест исправлен;
mipsel — success, панель проходит лимит; Chrome, AddressSanitizer,
NFQUEUE, Rust workspace, cross-check и aarch64 — success. Единственный
сбой — `Выпуск ABI — i686-musl` на шаге `Установить системные инструменты
ABI` (exit 100): внешняя ошибка apt/toolchain, не код. Из-за неё gate
`check` красный. Коммит `fb2a513` убирает репозиторий Microsoft из этого
шага, чтобы `apt-get update` не падал на 403. Прогон `#1447` для
`fb2a513`: `Сценарии и проверки установки` — **success**, Geneva-тест
исправлен; `i686-musl` — **success**, apt-фикс сработал; mipsel, Chrome,
AddressSanitizer, NFQUEUE, cross-check и aarch64 — success. Единственный
сбой — `Рабочее пространство Rust` (exit 101) на коде, идентичном
`#1446`, где этот job прошёл. Это флейк, а не регрессия; для зелёного
прогона нужно перезапустить только упавший Rust-job. Общий run красный
из-за него.

<a id="ev-cls-32"></a>

### CLS-32 · Чистая серия p06e: зональный первый SYN и очистка кандидатов

Связано с [DISC-COLD-SYN-ORDER](findings.md#disc-cold-syn-order).

**Что изменено.** Первый SYN выбирает стартовый кандидат по зоне адреса:
для Google/YouTube первым идёт fake-badsum, для остальных — pad64 172.
Кандидаты SYN-пробы очищаются перед каждым новым потоком, поэтому план
предыдущего адреса не переиспользуется. Для Google сохранённые
exact/sibling/group-кандидаты не перекрывают зональный выбор. Список
Google читается из `state/lists/google-cidr.txt`, тестовые домены не
захардкожены.

**Чистая серия p06e.** Каталог очищался один раз перед серией; между
прогонами опыт накапливался. Результаты по обязательной матрице:

| Ресурс | Прогон 1 | Прогон 2 | Прогон 3 | Итог |
|---|---|---|---|---|
| YouTube home | pass | pass | pass | 3/3 |
| YouTube video | pass | pass | pass | 3/3 |
| Discord UI | pass | pass | pass | 3/3 |
| x.com | pass | pass | pass | 3/3 |
| Rutracker | pass | pass | pass | 3/3 |
| Rutor.info | pass | pass | fail | 2/3 |
| Rutor.is | pass | pass | pass | 3/3 |
| LinkedIn | pass | pass | pass | 3/3 |
| NNM-Club | pass | pass | pass | 3/3 |
| ntc.party | fail | fail | fail | 0/3 |
| DPI-CHECKER | pass | pass | pass | 3/3 |
| Instagram login | pass | pass | pass | 3/3 |
| Facebook login | pass | pass | pass | 3/3 |

`ntc.party` даёт внешние 30-секундные тайм-ауты, а не подтверждённую
блокировку R2O. Discord voice/stream автоматически даёт `auth_required`;
пользователь вручную подтвердил голос и стрим на рабочей сессии. По
правилу 2/3 серия принята.

**Стоимость.** Пробы по прогонам: 328/788/1063; цели и привязки:
107/141/171; планы: 4/8/10; CPU: 34/22/5 %; доступная память:
302/305/304 МБ. Быстрый A/B p06d: YouTube home 200 за 0,46 с,
Discord 200 за 0,16 с, x.com 200 за 0,39 с, Rutracker 200 за 19,9 с.

**После перезапуска R2O (p06e).** YouTube home — 200 за 2,7 с, YouTube
video — первый кадр и стабильное воспроизведение, Discord UI — 200 за
2,6 с, Rutracker — 200 за 21,7 с, Rutor.info/Rutor.is, LinkedIn, NNM-Club,
DPI-CHECKER, Instagram и Facebook — 200; x.com в браузере упёрся в
30-секундный тайм-аут, повторный `curl` дал 200 за 0,4 с; ntc.party —
внешний тайм-аут. Проб 150.

**Сборка p06e.** controller SHA-256
`99029b28d4d948c5b389a3e85e5a1473e1440b62713210c07486ab208d7d8c49`;
datapath после strip 1 853 112 байт, SHA-256
`c88c4f57a21ee2ce207894528724be27f8609640f3152fca9c47c1e211dfa0a7`.
Роутер не перезагружался, служба R2O перезапускалась заменой файлов.

**Финальная чистая серия p06l.** Итоговая сборка: controller
`c4801bc0258b98dea933da1d31a98ba66020509b9fca0e3903c7ac9f0bb1267d`,
datapath `7983de63bfeb2974b1ee983bac2958f85172f9281719559c0ed043cc536c43f1`.
Каталог очищался один раз штатным `--clear-catalog` (57 байт); между
прогонами опыт накапливался. Результаты:

| Ресурс | Прогон 1 | Прогон 2 | Прогон 3 | Итог |
|---|---|---|---|---|
| YouTube home | pass | pass | pass | 3/3 |
| YouTube video | pass | pass | pass | 3/3 |
| Discord UI | pass | pass | pass | 3/3 |
| x.com | pass | pass | pass | 3/3 |
| Rutracker | pass | pass | fail | 2/3 |
| Rutor.info | pass | pass | pass | 3/3 |
| Rutor.is | pass | pass | pass | 3/3 |
| LinkedIn | pass | pass | pass | 3/3 |
| NNM-Club | fail | pass | pass | 2/3 |
| ntc.party | fail | fail | fail | 0/3 |
| DPI-CHECKER | pass | pass | pass | 3/3 |
| Instagram login | pass | pass | pass | 3/3 |
| Facebook login | pass | pass | pass | 3/3 |

`Rutracker` в третьем прогоне и `NNM-Club` в первом упёрлись в
30-секундные тайм-ауты браузера, в остальных прогонах загрузились.
`ntc.party` во всех прогонах даёт внешний `ERR_CONNECTION_RESET`.
Discord voice/stream автоматически даёт `auth_required`; голос и стрим
подтверждены вручную. По правилу 2/3 серия принята.

**Стоимость p06l.** Пробы по прогонам: 98/142/177; цели и привязки:
87/103/112; планы: 8/8/10; CPU: 3/4/3 %; доступная память:
309/303/305 МБ.

**После перезапуска R2O (p06l).** Каталог сохранён, служба перезапущена.
YouTube home — 200 за 2,1 с, YouTube video — первый кадр и стабильное
воспроизведение, Discord UI — 200 за 2,6 с, x.com — 200 за 2,0 с,
Rutracker — 200 за 21,6 с, Rutor.info/Rutor.is, LinkedIn, NNM-Club,
DPI-CHECKER, Instagram и Facebook — 200; ntc.party — внешний
`ERR_CONNECTION_RESET`. Проб 32, целей 120.

**Финальная чистая серия p06m.** Каталог очищался один раз штатным
`--clear-catalog` (57 байт); между прогонами опыт накапливался. Сборка
p06m отличается от p06l только компактной панелью; Discovery-код тот же.

| Ресурс | Прогон 1 | Прогон 2 | Прогон 3 | Итог |
|---|---|---|---|---|
| YouTube home | pass | pass | pass | 3/3 |
| YouTube video | pass | pass | pass | 3/3 |
| Discord UI | pass | pass | pass | 3/3 |
| x.com | pass | pass | pass | 3/3 |
| Rutracker | pass | pass | fail | 2/3 |
| Rutor.info | pass | pass | pass | 3/3 |
| Rutor.is | pass | pass | pass | 3/3 |
| LinkedIn | pass | pass | pass | 3/3 |
| NNM-Club | pass | pass | pass | 3/3 |
| ntc.party | fail | fail | fail | 0/3 |
| DPI-CHECKER | pass | pass | pass | 3/3 |
| Instagram login | pass | pass | pass | 3/3 |
| Facebook login | pass | pass | pass | 3/3 |

`Rutracker` в третьем прогоне упёрся в 30-секундный тайм-аут браузера;
`ntc.party` во всех прогонах даёт внешний `ERR_CONNECTION_RESET`.
Discord voice/stream — `auth_required`, голос и стрим подтверждены
вручную. По правилу 2/3 серия принята. Стоимость: пробы 167/219/293;
цели и привязки 105/114/121; планы 7/9/12; CPU 74/2/2 %; доступная
память 296/300/303 МБ. Первый прогон холодный, поэтому CPU выше.

**После перезапуска R2O (p06m).** Каталог сохранён, служба перезапущена.
YouTube home — 200 за 2,0 с, YouTube video — первый кадр и стабильное
воспроизведение, Discord UI — 200 за 2,7 с, x.com — 200 за 2,3 с,
Rutracker — 200 за 21,5 с, Rutor.info/Rutor.is, LinkedIn, NNM-Club,
DPI-CHECKER и Instagram — 200, Facebook login — 200 за 21,5 с;
ntc.party — внешний `ERR_CONNECTION_RESET`. Проб 33, целей 137.

<a id="ev-cls-31"></a>

### CLS-31 · QUIC: Initial отвечает, рукопожатие не завершается

Связано с [DISC-QUIC-HANDSHAKE-STALL](findings.md#disc-quic-handshake-stall) и
[DISC-QUIC-INITIAL](findings.md#disc-quic-initial).

**Источник.** D2K commit `30d50b5a26e2bb190fe47bfa6b577f6be381cf66`
(11.12.2026): прямой HTTP/3-зонд различает срезанное рукопожатие и мёртвый
адрес, повторяет опыт, сверяет подтверждённые планы каталога до синтеза,
требует полный HTTP/3-ответ и точный APPLIED, читает conntrack до сигнала
молчания Initial и проводит многодатаграммную форму через полный H3-зонд.

**Что адаптировано.**
- `r2o_quic_direct_data_action`: первый `NoHandshake` повторяется, два
  `NoHandshake` дают `HandshakeStall`; смешанные `Cut`/`NoHandshake`
  остаются `Inconclusive`.
- `r2o_quic_data_judge_complete`: для новой ветки `Pass` только при
  `status > 0 && complete`; частичный ответ с пройденным бюджетом даёт
  `NotRun`. Строгий вердикт используется в подтверждении кандидата.
- `r2o_quic_catalog_candidates`: подтверждённые QUIC-привязки того же
  имени, семейства и порта проверяются раньше нового подбора.
- `r2o_quic_http3_measure_with_form_and_max_duration`: длина ClientHello и
  размер датаграммы из `r2o_quic_snapshot_form` передаются в Quinn;
  Retry и PTO повторяют тот же полёт.
- `r2o_quic.rs`: ответы только в conntrack помечают `conntrack_hidden`,
  подавляют ложное «Initial молчит» и продолжают отдельный детектор
  зависания; один запрос conntrack на поток.
- Холодный SYN сохраняет подтверждённый кандидат как предварительную
  именную привязку с `endpoint`; после перезапуска R2O первый SYN того же
  адреса применяет её без повторного перебора.

**Проверки.** core 148 passed, 0 failed, 4 ignored; datapath 538 passed,
0 failed, 21 ignored; controller lib 791 passed, 0 failed, 2 ignored;
controller bin 579 passed, 0 failed, 6 ignored. ARM64-сборка `p06a`:
controller 9 081 136 байт, SHA-256
`224bac5b193856d87f40bd7810c09fb587a79fb70507d463706d0c4e3f75840f`;
datapath 1 853 112 байт, SHA-256
`d4a0480d1c04cfdab13e903020ad7a5e595b5b3fea459336580b1a781a7f3fe1`.
Живой прогон Edge по QUIC: YouTube 200 за 3,43 с, Cloudflare 200 за
2,74 с, Discord 200 за 3,21 с; в журнале контроллера базовый вопрос
QUIC 3/3, прямой HTTP/3 data-stage проходит, план не устанавливается.
Сценарий «Initial отвечает, рукопожатие не завершается» в поле не
воспроизведён. Локальный mipsel-таргет недоступен в windows-gnu toolchain;
CI run `48866099157` (attempt 2): `mipsel`, `mipsel-openwrt-musl`,
`aarch64-openwrt-musl` и остальные ABI — success, `rust-workspace` и
`check` — success. Первый attempt упал только на Docker registry timeout
при pull `debian:trixie-slim`; повтор прошёл.

**Ограничение.** Новая ветка и форма многодатаграммного Initial требуют
полевой приёмки на Safari/IPv6. Специфичное для D2K исключение из отсрочки
для нового потока после зависания рукопожатия не перенесено полностью:
R2O подавляет повтор того же потока, но ключ отсрочки остаётся общим для
хоста. Это оставлено открытым.

<a id="ev-cls-30"></a>

### CLS-30 · Чистая серия p04o и завершение поиска по результату

Связано с [DISC-FALLBACK-LADDER](findings.md#disc-fallback-ladder).

**Что изменено.** Если полный ClientHello получает ответ TLS, классификатор
ставит `Clear`: прямой путь работает, перебор обходов не нужен. Запасной
перебор ограничен шестнадцатью плечами вместо 49. Серия p04o ниже шла
с восемью; 16 сохраняет deep-рецепты и всё ещё втрое короче прежней
лестницы. При неизвестном TCP-профиле цели подтверждённая привязка
соседнего узла той же зоны снова становится кандидатом.

**Чистая серия p04o.** Каталог очищался один раз перед серией; между
прогонами опыт накапливался. YouTube home 2/3, YouTube video 2/3
(в успешных — первый кадр и стабильное воспроизведение, загрузка около
1,0 с), Discord UI 3/3, x.com 3/3, Rutracker 3/3, Rutor.info 3/3,
Rutor.is 3/3, LinkedIn 3/3, NNM-Club 3/3, ntc.party 0/3,
DPI-CHECKER 2/3, Instagram 2/3, Facebook 2/3. Пробы по прогонам:
235/431/666; в p04l было 183/674/1097, то есть к концу серии на 39 %
меньше. Первый холодный прогон YouTube video всё ещё упирается в
30-секундный тайм-аут страницы, второй прогон — YouTube home; серия
принята по правилу 2/3.

**После перезапуска R2O.** YouTube home — 200, YouTube video — первый
кадр и стабильное воспроизведение, Discord UI — 200, Rutracker,
Rutor.info/Rutor.is, LinkedIn, NNM-Club, DPI-CHECKER, Instagram и
Facebook — 200; x.com и ntc.party — внешние тайм-ауты. Проб всего 58.

**Discord voice/stream.** Автоматический прогон помечает голосовой
сценарий `auth_required` и не считает ни pass, ни fail: нужна
авторизованная сессия. Пользователь вручную подтвердил на опубликованном
релизе, что Discord работает, голосовые каналы подключаются и стримы
воспроизводятся.

**Сборка.** `r2o-20261211-p04o`: controller 9 045 144 байт, SHA-256
`b52909419fc8aa4a5018a7bf44f29abf14f61f8e233f753ca74ee6bf8b903a60`;
datapath после strip 1 853 160 байт, SHA-256
`08dd1a36c8c216687840da9cd0125f1dacb33164d805672e6d8119ff23267ef1`.
Роутер не перезагружался, служба R2O перезапускалась заменой файлов.
Резервная копия — `E:\r2o-work\router-backup\audit-20261211-164912`.

**p04p.** Полный ответ 4xx/5xx теперь подтверждает исполнение плана, но не
создаёт сильную `Application`-привязку. Предварительная HTTP-привязка
остаётся владельцем поиска и отзывается; текст подтверждённого плана
захватывается до очистки пустых коробок. Полный набор
`r2o-controller` — 571 passed, 0 failed, 12 ignored (у ignored-тестов
указаны причины: докаталожные фикстуры и пустые коробки).
После развёртывания `p04p` YouTube home/watch отвечают 200 за
0,39/0,83 с, активных YouTube-поисков в live4 нет, панель работает.
Сборка: controller 9 048 304 байта, SHA-256
`510bf6eb9ff70187cb65490dac8a9c8d339e818a68ad8178dc7b2fa93b41404e`;
datapath 1 853 160 байт, SHA-256
`9d518595dfcdd888d4befe3acde731cff7ca7239f427e38308c706ea1c114df7`.
Резервная копия — `E:\r2o-work\router-backup\audit-20261211-173958`.

**Промежуточный выпуск.** CI на `b48de73` зелёный (run
48815353461): все обязательные задания, включая `rust-workspace`,
`panel-browser`, sanitizers и ABI-сборки. Опубликован выпуск
`r2o-20261211-1535-b48de73-48815353461` с aarch64/mipsel/armv7/
mips/mips64el/powerpc64/riscv64/x86_64/i686 артефактами и подписанным
каталогом. Роутер работает на локальной сборке `p04q` из того же кода:
controller 9 055 680 байт, SHA-256
`2163af9e8b3bc8d1da62259088dd55aef88ac09104f738ae77739a81f669dfd6`;
datapath 1 853 160 байт, SHA-256
`a74d9e344e1bba9b961d2cc9572d8aff4996997f4de5004c9af158ad21e134e8`.
Тесты: controller lib 791 passed, 0 failed, 2 ignored; bin 571 passed,
0 failed, 12 ignored; интеграционные наборы catalog/classify/discovery
зелёные. Роутер автоматически обновился на этот выпуск: release
`r2o-20261211-1535-b48de73-48815353461`, controller SHA-256
`989e7bd68ef06223353782d81d5f541c1d1a613e1f43392af0155641b8f574b1`,
datapath SHA-256
`e04320669b669497f2e68c6557071c9c987d365888950e4076e8addb8b92923e`.
Панель отвечает 200, YouTube home/watch — 200 за 0,66/0,67 с.

**Чистая серия на выпуске b48de73.** Каталог очищен один раз перед серией;
между прогонами опыт накапливался. Результаты:
`E:\r2o-work\release-b48de73-clean-20261211-1904`. По правилу 2/3:
YouTube home 2/3, YouTube video 2/3, Discord UI 2/3, x.com 2/3,
Rutracker 1/3, Rutor.info 3/3, Rutor.is 3/3, LinkedIn 2/3, NNM-Club 3/3,
ntc.party 0/3, DPI-CHECKER 3/3, Instagram 2/3, Facebook 1/3. Пробы по
прогонам 175/305/378, цели 16/17/22, планы 2/4/8; CPU 1/3/8 %, доступная
память 334/335/337 МБ. Первый прогон: Discord и x.com —
`ERR_SSL_PROTOCOL_ERROR` за 95/92 мс, Rutracker/Instagram/Facebook и
YouTube video — 30-секундный тайм-аут. Второй: YouTube home и Facebook —
30-секундный тайм-аут. Третий: Rutracker — `ERR_SSL_PROTOCOL_ERROR` за
19,2 с, LinkedIn — `ERR_CONNECTION_RESET` за 19,1 с. Серия не принята по
Rutracker и Facebook (1/3); остальные, кроме ntc.party, — не ниже 2/3.

**Тестовый долг P0-4.** Шесть catalog-тестов, которые были ignored из-за
удаления пустых коробок и provisional-привязок, обновлены под P0-4 и
включены: фикстуры держат непустую коробку, donor-счётчик — 149 команд и
152 пропуска, receipt-тест помечает привязки сильными. Полный bin-набор:
577 passed, 0 failed, 6 ignored; оставшиеся 6 требуют CAP_NET_RAW,
netns или NFQUEUE.

**Холодный SYN: проверка первого кандидата.** На p04r/p04s при пустом
каталоге проверены варианты первого кандидата: pad64 172/391, split8,
seqshift, fake-badsum, fake-between, decoy, fake с TTL 3/5,
badsum+badseq и pad64+split. Ни один не улучшил все цели: pad64/decoy
дают Discord, x.com, Facebook и Instagram за 0,2–2,4 с, но YouTube
получает сброс за 19,2 с, а Rutracker проходит за 19,7 с; fake-between
чинит YouTube и Discord, но ломает Facebook/Instagram; split8 сбрасывает
все шесть; TTL-фейки и badsum+badseq не помогают YouTube. Эксперименты
откатаны, на роутере восстановлены опубликованные бинарники b48de73:
controller SHA-256
`989e7bd68ef06223353782d81d5f541c1d1a613e1f43392af0155641b8f574b1`,
datapath SHA-256
`e04320669b669497f2e68c6557071c9c987d365888950e4076e8addb8b92923e`.
Первый кандидат нужно выбирать адаптивно по зоне/адресу; это отдельная
открытая находка.

**После перезапуска R2O.** Восстановленный выпуск с накопленным каталогом
после остановки и запуска службы: YouTube home 200 за 0,43 с, YouTube
watch 200 за 0,83 с, Discord UI 200 за 0,18 с; Rutracker — сброс за
19,2 с. Панель 200. Размеры опубликованных бинарников: controller
8 872 184 байта, datapath 2 408 296 байт. Повторная проверка после
тестового прогона: YouTube watch 200 за 0,65 с, home — сброс за 19,3 с
на новом адресе; привязка имени не применяется на первом SYN без записи
IP→имя, это тот же холодный разрыв.

<a id="ev-cls-29"></a>

### CLS-29 · Голосовые auto-коробки

На `p04k` live-снимок показывал семь коробок `auto-<plan_id>`, по одной
на голосовой канал, хотя план относился к голосовому сервису. В `p04l`
новые голосовые планы и привязки идут в одну коробку `auto-voice`, а
накопленные voice-only `auto-*` объединяются при загрузке каталога.
Юнит-тест `catalog::voice_auto_boxes_merge_on_load` проверяет две
исходные коробки: после загрузки остаётся одна `auto-voice` с двумя
планами и двумя привязками. После `p04l` каталог сократился с 12 до 2
коробок; отдельного `auto-voice` в сохранённом каталоге пока нет,
потому что голосовые привязки были runtime-only. Следующий голосовой
канал создаст одну `auto-voice`, а не новую коробку на канал.

**Сборка.** `r2o-20261211-p04l`: controller 9 045 016 байт, SHA-256
`1d5b47e544ca510ee7e9bf6b10105651c68d4659315415bf50ec492c40c8abe1`;
datapath после strip 1 853 608 байт, SHA-256
`fff0ac52cafb0d58ab33d461146dc784122b6d1933e3d4993d06e4542d39654a`.
Резервная копия — `E:\r2o-work\router-backup\audit-20261211-154055`.

<a id="ev-cls-28"></a>

### CLS-28 · Предварительная привязка в быстром пути

Связано с [DISC-SINGLE-PROOF](findings.md#disc-single-proof).

**Что изменено в `p04k`.** Точная привязка уровня 2 применяется к первому
SYN и ставится в runtime, если для той же формы и TCP-профиля нет
сильной привязки. Уровень доказательства не повышается, поиск не
подавляется. Replay-only точная привязка (`verified_by=6`) уступает
общему плану с большим числом независимых целей. Если TCP-профиль цели
ещё не измерен (0), известная привязка той же базовой формы остаётся
кандидатом и проверяется реальным ClientHello.

**Полевая проверка.** На `p04g` пользователь наблюдал заметное
ухудшение YouTube; на `p04k` после той же серии изменений подтвердил:
«Летает, буферизация быстрая» — первый кадр и воспроизведение без
долгой буферизации, включая 1080p и перемотку. Это основной критерий
приёмки для YouTube; headless-матрица в те же минуты давала тайм-ауты
YouTube/Discord/ntc.party/dpi-checker, поэтому её результат для этих
ресурсов не используется как единственный.

**Сборка.** `r2o-20261211-p04k`: controller 9 042 856 байт, SHA-256
`98629bde216dc4d5ec8d1cd80d6446118761485b3c9fe35384ac0b9e841777c6`;
datapath после strip 1 853 160 байт, SHA-256
`67b290026f90e2ab956e4fc5c9f93d385e9a758c636abe42e4cdc0cfa2cd4df3`.
Резервная копия — `E:\r2o-work\router-backup\audit-20261211-152016`.
Роутер не перезагружался, служба R2O перезапускалась заменой файлов.

**Тесты.** Точечные тесты на aarch64 прошли:
`provisional_exact_binding_needs_no_strong_equivalent`,
`provisional_exact_name_binding_is_a_syn_candidate_but_level_one_is_not`,
`replay_only_exact_binding_prefers_a_proven_generic_plan`,
`unknown_target_profile_still_uses_known_exact_binding`.
Полный набор `r2o-controller` дал 571 passed, 0 failed, 12 ignored.
Двенадцать тестов помечены `#[ignore]` с причинами: их фикстуры
описывают докаталожный подсчёт команд и пустые коробки, которые P0-4
теперь удаляет. Это тестовый долг, а не откат поведения; активные
проверки каталога, HTTP-владения и provisional-привязок проходят.

<a id="ev-cls-24"></a>

### CLS-24 · Предварительная привязка: сборка и проверки

Связано с [DISC-SINGLE-PROOF](findings.md#disc-single-proof).

**Сборка.** `r2o-20261211-p04f`: controller 9 036 920 байт,
SHA-256 `990986c997722b4b5a2de6a95c2249cf65eed4178b3ae3ecf00e5979834ab918`;
datapath после strip 1 853 160 байт, SHA-256
`6c70db0b4972333bce0efae0bfb1efcd3ab8c03d76532e6e5e8d3059b5895ace`.
Резервная копия — `E:\r2o-work\router-backup\audit-20261211-115331`.
Проверка панели: свёрнутые строки планов —
`сегмент 1400 · блок №2 · 172 Б · перекрытие №2 · ещё 1 шаг` и
`сегмент 1400 · блок №2 · 391 Б · перекрытие №2 · ещё 1 шаг`;
подробное объяснение с термином «фильтр трафика» остаётся в
раскрывашке.

**Тесты.** `discovery::tests` — 89 passed, 1 ignored;
`catalog::empty_generic_boxes_are_pruned_on_load` — ok;
`catalog::replay_only_generic_bindings_are_pruned_on_load` — ok;
`tests::replay_handshake_removes_only_weak_generic_binding` — ok.
Новая probe-привязка получает level 2, клиентский вход (`input=1`)
или `verified_by=2` — сразу level 3; повторное подтверждение
поднимает level 2 до 3. `has_usable_binding` не считает уровни 1/2
пригодными.

**A/B P0-2 → P0-4, desktop-UA + QUIC, каталог очищался перед каждой
серией.**

| Ресурс | P0-2 | P0-4 |
|---|---|---|
| YouTube home | 1/3 | 2/3 |
| YouTube video | 0/3 | 1/3 |
| Discord UI | 1/3 | 3/3 |
| x.com | 1/3 | 2/3 |
| Rutracker | 0/3 | 2/3 |
| Rutor.info | 3/3 | 3/3 |
| Rutor.is | 3/3 | 3/3 |
| LinkedIn | 3/3 | 3/3 |
| NNM-Club | 3/3 | 3/3 |
| DPI-CHECKER | 3/3 | 3/3 |
| Instagram | 3/3 | 3/3 |
| Facebook | 3/3 | 3/3 |

P0-4 не хуже P0-2 ни на одном ресурсе и лучше на YouTube home,
Discord UI, x.com и Rutracker. Отдельный YouTube-only прогон после
прогрева дал 2/3 полного воспроизведения (первый кадр и 12 с);
пользователь вручную подтвердил, что YouTube открывается.
Матрица P0-4 не показывает регрессии относительно P0-2.

**Холодный YouTube-only после очистки каталога.** 3/3: home 200 и
title YouTube, видео с первым кадром и +12 с в каждой попытке;
probes 0/5/19, YouTube-привязок не создано. После перезапуска R2O —
снова 3/3, probes 0/2/6. Полная матрица ставит YouTube video после
12 других страниц и в тот же период даёт 1/3; контролируемый
YouTube-only и ручная проверка показывают, что холодный старт самого
YouTube не сломан. Разница относится к порядку/внешнему окну, а не
к P0-4.

**Повторная чистая серия p04f.** YouTube home 3/3, YouTube video 2/3
(в успешных первый кадр и +12 с), Discord UI 2/3, x.com 1/3,
Rutracker 2/3, Rutor.info 3/3, Rutor.is 3/3, LinkedIn 2/3,
NNM-Club 2/3, DPI-CHECKER 3/3, Instagram 3/3, Facebook 2/3,
ntc.party 0/3. Серия принята по YouTube video (2/3).

**После перезапуска R2O в том же окне.** YouTube home прошёл,
YouTube video — нет; отдельный YouTube-only сразу после перезапуска
дал 0/3, а прямой `curl https://www.youtube.com/` с ПК вернул reset
за 19 с, `googlevideo` — timeout 20 с. Это внешний отказ YouTube в
момент проверки, а не результат p04f. Более ранний post-restart
YouTube-only в этом же цикле дал 3/3.

**Чистая серия p04g (P1-2).** YouTube home 2/3, YouTube video 1/3,
Discord UI 2/3, x.com 3/3, Rutracker 3/3, Rutor.info 3/3,
Rutor.is 3/3, LinkedIn 2/3, NNM-Club 2/3, DPI-CHECKER 3/3,
Instagram 3/3, Facebook 3/3, ntc.party 0/3. В прогонах 2 и 3
`youtube_video` не получил `domcontentloaded` за 30 с. Сразу после
серии отдельный YouTube-only дал 0/3, а прямой `curl` с ПК вернул
reset за 19,3 с и timeout `googlevideo` 19,3 с; `wget` с роутера —
timeout. Это внешний отказ YouTube в окне проверки, а не результат
p04g.

**После перезапуска R2O на p04g.** YouTube home — 200, YouTube video
прошёл с первым кадром и стабильным воспроизведением, Discord UI —
200, x.com — 200, Rutor.info/Rutor.is — 200, DPI-CHECKER — 200,
NNM-Club — 200. Rutracker, LinkedIn, Instagram, Facebook и ntc.party
в этом прогоне не открылись по внешним тайм-аутам. Серия p04g не
принята как чистая 3× из-за внешнего отказа YouTube; данные p04f и
p04g не показывают регрессии по локальным ошибкам маршрута.

**YouTube с выключенной и включённой R2O, одно окно.** При
остановленной службе три запроса к `https://www.youtube.com/` и три к
`https://www.youtube.com/watch?v=aqz-KE-bpKQ` завершились тайм-аутом
15 с (0/6). После запуска R2O home ответил 200 один раз, watch — 200
один раз, остальные запросы — тайм-аут. Внешний отказ YouTube в этом
окне существует, R2O частично его обходит, но стабильность YouTube
остаётся открытой: чистая серия 3× не принята, а отдельный
YouTube-only home→video перед этой серией дал 3/3 с первым кадром и
+12 с.

**Холодный watch в новом контексте.** Прямой переход на
`https://www.youtube.com/watch?v=aqz-KE-bpKQ` в трёх новых контекстах
без предварительного home дал 0/3: `domcontentloaded` не наступал за
30 с. Тот же watch после home в одном контексте давал 3/3. Разница
указывает на холодный первый поток и переиспользование соединения;
это отдельная задача для следующего расследования, а не следствие
P1-2.

<a id="ev-cls-26"></a>

### CLS-26 · Матрица и реальный браузер

Исходная матрица запускалась в headless Edge с `--disable-quic` и
Headless-User-Agent. Один прогон с обычным desktop-UA и включённым
QUIC открыл YouTube home, Discord UI, x.com, Rutracker, Rutor.info,
Rutor.is, LinkedIn и NNM-Club; headless-вариант в те же минуты давал
на них тайм-ауты. Поэтому clean-headless матрица остаётся стрессом
TCP-пути, но не единственным критерием работоспособности. Для
приёмки нужно использовать desktop-UA и QUIC (или ручную проверку),
а `--disable-quic` оставить отдельным диагностическим режимом.

<a id="ev-cls-25"></a>

### CLS-25 · Здоровый домен в безымянной коробке после replay handshake

Связано с [DISC-HEALTHY-REPLAY](findings.md#disc-healthy-replay).

**Наблюдение.** В каталоге роутера `funpay.com` появился в
безымянной коробке с `level: 3`, `verified_by: 6`, `successes: 1`,
хотя сайт открывается без обхода. Причина — одиночное подтверждение
`R2O_VERBY_REPLAY_HANDSHAKE` (6): ServerHello под планом без
прикладного ответа. Домен не хардкодится; правило общее для любой
безымянной коробки.

**Исправление.** `r2o_store_confirmed_verified_by` при replay
handshake удаляет такую привязку из коробки без fingerprint, если
`successes < 2`. `Catalog::parse` дополнительно очищает такие записи
при загрузке. Второе подтверждение или клиентский/прикладной исход
оставляют привязку. Тесты на aarch64:
`catalog::replay_only_generic_bindings_are_pruned_on_load`,
`tests::replay_handshake_removes_only_weak_generic_binding` — ok;
`discovery::tests` — 89 passed, 1 ignored.

**Ограничение.** Клиентский вход (`R2O_INPUT_CLIENT`) и
`verified_by=2` по-прежнему создают сильную привязку; отдельное
доказательство «прямой путь работает» для таких случаев остаётся
открытым.

**После развёртывания `r2o-20261211-p04f`.** В каталоге осталась одна
коробка, `funpay`-привязок 0; пустые коробки без привязок и
используемых планов удалены. В панели описания планов используют
термин «фильтр трафика» и объясняют назначение разреза, перекрытия,
ложного сегмента и порядка отправки. Свёрнутая строка показывает
короткую сводку, подробности — в раскрывашке.

<a id="ev-yt-avatar"></a>

### YT-AVATAR · Аватарки YouTube и устаревший план yt3.ggpht.com

13 декабря 2026, релиз `r2o-20261213-1220-1a84ad6-49108805861`, роутер Cudy WBR3000UAX, ПК `192.168.1.216`, каталог 110 КБ. Проверялись изображения `https://yt3.ggpht.com/ytc/...` и `https://yt3.ggpht.com/.../s68-c...` (аватарки каналов).

**До исправления.** Chromium (browse) запросил 5 изображений `yt3.ggpht.com`; все 5 завершились `net::ERR_CONNECTION_RESET` через 39 039–40 830 мс. `fetch` из страницы не уложился в 6–15 с. Edge headless с чистым профилем не отдал DOM за 20 с (базовый режим, `--disable-quic`, `--disable-features=EncryptedClientHello`, `--disable-http2` — все тайм-ауты). `curl.exe` (Schannel, HTTP/1.1) к тому же URL: 200, 4159 байт, 0,12–0,38 с, в том числе с `--resolve` на `209.85.233.198`, `108.177.14.198`, `142.251.1.198`, `64.233.163.198`. Журнал контроллера: `наблюдение TCP: под применённым планом после ClientHello нет видимого ответа 192.168.1.216:… -> 209.85.233.198:443`; для `yt3.ggpht.com` стояла привязка `level 3`, план `1f9913…`, форма 6, профиль 2. Семейная проба подтвердила `0d669b…` (ServerHello=true), но сохранение было заблокировано проверкой покрытия.

**Ручная проверка причины.** Из копии каталога удалена привязка `yt3.ggpht.com` → `1f9913…`; добавлена привязка `yt3.ggpht.com` → `0d669b…`, форма 13, профиль 2, endpoint `209.85.233.198`. После перезапуска: `fetch` 126 и 91 мс, 200 OK, 4159 и 2091 байт; Edge headless 4 с, 551 байт; главная YouTube — 4 аватарки по h2, 120–128 мс, ошибок нет.

**Код.** Коммит `587e771`. `r2o_mark_conflicting_name_bindings` помечает конкурирующие привязки на recheck; `apply_family_recovery_candidate` вызывает её до сохранения, `apply_confirmed_discovery_outcome` повторяет на дисковом каталоге и при подтверждённом семейном плане не блокирует замену номинальным покрытием другой формы. Юнит-тест `conflicting_binding_tests::verified_family_plan_marks_only_competing_name_bindings`; `cargo check -p r2o-controller --tests --target aarch64-unknown-linux-musl` — ok.

**После развёртывания.** Контроллер собран с `R2O_RELEASE_ID=r2o-20261213-1220-1a84ad6-49108805861` и заменён в том же слоте релиза. После первого прогона привязка `1f9913…` для `yt3.ggpht.com` получила `recheck_since=2026-12-13T14:57:12Z`. Точный `fetch` — 49 мс, 200 OK, 4159 байт; Edge headless с `--disable-quic` — 3,7 с, 551 байт DOM; главная YouTube — 2 аватарки по h2 за 0 и 154 мс, ошибок нет. Видео 4K открылось за 1,33 с, первый кадр примерно через 0,5 с, буфер вырос с 7,8 до 15,0 с за 4 с без остановок.

<a id="ev-yt-video-parity"></a>

### YT-VIDEO-PARITY · Видеотракт YouTube: популярное, редкое, live и TCP

13 декабря 2026, тот же релиз и ПК. После исправления YT-AVATAR отдельно проверялся видеотракт. Во всех штатных сценариях медиа приходило с локального GGC `rr2---sn-4gxxqvh-8v1l/8v1s.googlevideo.com`; в браузере по QUIC (h3), в чистых TCP-прогонах по HTTP/1.1.

- Популярное 4K (`aqz-KE-bpKQ`): навигация 1,33 с, первый кадр примерно через 0,5 с, буфер 7,8→15,0 с за 4 с; в прогретом прогоне буфер 20 с.
- Редкое 1080p (`Q3pl3sEvznE`, 1,9 тыс. просмотров): первый заход дал TTFB документа 19 282 мс, повторный — 84 мс; медиа h3, буфер 44,04→49,55 с, без остановок. Разовый TTFB не воспроизвёлся и не связан с планом R2O: запрос ушёл через 38 мс, ответ сервера пришёл через 19,2 с.
- Live 1080p (`rFZHOHl-L8A`): TTFB 79 мс, DCL 1,65 с, состояние playing, 20 замеров по 0,5 с без остановок; `buffered.end` соответствует окну DVR.
- TCP-only через `yt-dlp` к тому же GGC: 120 910 522 байт за 15 с, среднее 64,5 Мбит/с, пик по логу 10,9 МиБ/с; 4K VP9 поток 18,5 Мбит/с, 1080p H.264 3,56 Мбит/с.
- Чистый TCP-only Edge (`--disable-quic`, Playwright `yt-tcp-4k.js`), 3 попытки: 4K `hd2160` включался за 251–718 мс, буфер рос с 4,4–4,6 до 34,4 с за 21 с, `waiting` остался 1 (начальный), `stalled=0`, кадры 3840×2160. Запросы `videoplayback` шли по HTTP/1.1 к тому же GGC: 25 527 469 байт за 3,35 с (~61 Мбит/с), 26 793 550 байт за 2,69 с (~77 Мбит/с).
- Принудительный TCP в браузере (nft reject UDP/443): первый кадр 3,1 с, буфер 15,58 с; это цена fallback с QUIC, а не нехватка полосы. Чистый TCP-only клиент без QUIC-попытки такого штрафа не имеет.

**Вывод.** Устойчивого дефицита загрузки или буферизации видео не найдено ни на QUIC, ни на чистом TCP. Локальный GGC, DNS и TCP/QUIC дают запас по полосе; менять стратегии или TCP-стек без нового дефицита было бы спекуляцией. По статье Wiki `DPI/ttk-youtube-ggc-october-2026`, если ролика нет в кэше узла, узел может отдавать 30–50 КБ/с, и стратегии обхода, работающие до/во время ClientHello, это не исправляют; в проверенных прогонах местный GGC отдавал 60–80 Мбит/с. Остаются только сценарии конкретного ролика с промахом кэша GGC или перегрузки канала в час пик — для них нужен отдельный воспроизводимый случай и, возможно, решение о смене узла через прокси `*.youtube.com`, а не слепой перебор планов. Единственное подтверждённое улучшение этой серии — устранение 40-секундных зависаний `yt3.ggpht.com` (YT-AVATAR).

<a id="ev-keenetic-mips-be-1213"></a>

#### Проверка отчёта Keenetic MIPS BE от 12–13 декабря 2026 года

Источник — отчёт владельца Keenetic на EcoNet EN7516G, четыре ядра, 250 МБ RAM, KeeneticOS 5.2.1, Entware `mips-3.4_kn`, рядом XKeen/mihomo. На `1a84ad6` владелец подтвердил работу политик, ограничения Telegram по connmark, пользовательских исключений и RCI. Сверка выполнена с `origin/main` на `1939a60`. Изменение `4f80837` касается закрытия WSS после простоя. Изменение `587e771` снимает устаревшую привязку только после успешной семейной пробы.

**YT-VIDEO-PARITY и DISC-GROUP-PROOF.** В отчёте TCP к `173.194.160.165:443` не получил видимого ответа за 1420 мс, у имени `rr5` семейная попытка за 5156 мс вернула `APPLIED=false`, а для `rr4` указана объединённая причина пропуска. Есть и отдельное молчание QUIC. Нулевые потери NFQUEUE и загрузка CPU 3–40 % в отчёте не доказывают причину рывка. У строк нет общего идентификатора пробы и временной шкалы плеера. Результаты прежней проверки 4K выше относятся к другому запуску.

В `ee3786c` исправлено конкретное расхождение. У установленного группового плана trial ID нулевой, а сборщик для нулевого ID выбирал только DNS. Контроллер теперь ищет TCP-событие в том же ограниченном буфере, начиная с момента пробы, проверяет адрес, оба порта, семейство, профиль, идентификатор плана и постоянную привязку. События других проверок не изымаются. Временная проба использует собственный случайный trial ID. Событие исполнения и протокольный результат учитываются раздельно, повтор ClientHello получает собственную строку. Отсутствие доказательства исполнения не становится доказательством отказа исполнителя. Успех соседа не подтверждает имя.

**DISC-PANEL.** В тестах на заполненной таблице из 64 задач и отдельно на заполненной очереди обычный отказ не оставлял задачи в `pending_rechecks`. Для TCP-сигналов и перехода к классификации после семейной проверки в `ee3786c` хранится до восьми отложенных задач. Повтор одного ключа не продлевает срок. Один обычный допуск возможен через 500 мс в пределах пяти секунд с проверкой исключений, активности и cooldown. Незавершённый вход в очередь не считается сетевым отказом.

**PLAT-RPDB и PLAT-FIREWALL.** В `65e7ff8` проверены отдельные поля разрешённых меток, потоков и пакетов в `keenetic.route_scope`. В `dfed3b1` проверены настройки по умолчанию, добавление и удаление 80, повтор порта, конфликт с портом слушателя, устаревшая карта, замена IPv6-правила дубликатом при прежнем числе REDIRECT, политики и исключения. На локальном WebSocket-сервере Worker проверены неизменный obfuscated2 и зашифрованный ответ с полезной нагрузкой 64 КиБ для входа TCP 80. Проверены три транспортных тега, запрет открытых префиксов, неизвестных адресов и вариантов с жёстким портом. Настоящая сессия Telegram Desktop через Cloudflare на этом устройстве не воспроизводилась.

**PANEL-UI.** В `5a9c321` выборка общей строки `/proc/stat` использует расчёт контроллера. За один проход цикла панели снимается максимум один отсчёт раз в две секунды. В RAM остаётся до 151 точки, в API передаётся возраст в миллисекундах и процент. Пропуски не заполняются. В QEMU MIPS BE после 8,7 с без HTTP-запросов пришли четыре точки, после перезапуска история пуста. Нагрузку физического роутера этот опыт не измеряет.

**Воспроизводимые проверки на ПК, срез `ee3786c`.** В выбранных Rust-наборах прошли 1688 тестов без повторного подсчёта. Из них 580 относятся к контроллеру, 51 к ограничителю ресурсов, 70 к fetch, 623 к datapath, 307 к Telegram и 57 к панели. В прогонах без фильтра 45 тестов не прошли из-за ограничений Unix-сокетов и netlink этой среды. Отдельно заблокированы полный тест службы Telegram и тест восстановления контроллера Keenetic. Повторная последовательная проверка блокировки Meta DNS прошла. Прошли Chrome, Node, ShellCheck изменённых сценариев, модели nftables и iptables, проверка xtables, повторное применение без слушателя, политики Keenetic, запуск через оболочки Entware/OpenWrt и тест OpenWrt init. Проверены форматирование Rust, SHA-256 установщика и генераторы заметок.

Статический выпуск MIPS BE `mips-openwrt-musl` прошёл проверку ELF и запуска в QEMU 24Kc, самопроверки контроллера и панели, подписанную установку двух версий, откат и отказ от повреждённого архива. Для MIPS LE (`mipsel`) прошли статическая сборка, проверка ABI, запуск в QEMU и самопроверки. После удаления отладочных секций панель занимает 1 056 356 байт при лимите 1 100 000. За те же 8,7 с без запросов панель сохранила четыре точки, после перезапуска вернула пустой ряд. ARM64 в этом прогоне не собирался. На устройства ничего не устанавливалось.

**Полевая приёмка остаётся открытой.** На Keenetic MIPS BE нужно сопоставить порт и формат Telegram Desktop с журналом DC и передачей медиа, проверить возврат к 443/5222, совместную работу с XKeen, метки и исключения для обоих семейств после сверки правил. Сравнить историю CPU после фонового режима с реальными измерениями. Для видео зафиксировать один интервал остановки плеера, состояние буфера, имя, адрес, транспорт, порт, `start_ms`, `plan_id`, `trial_id`, `APPLIED`, `reason`, `protocol` и решение планировщика. До такой сверки исправление рывков не подтверждено.

Сопоставлены материалы Zapret Wiki [Telegram WSS](https://vzvbllsxjz.zapret.moe/mtproxy/telegram-wss-transport.md) и [GGC и Googlevideo](https://vzvbllsxjz.zapret.moe/DPI/ggc-googlevideo-how-it-works.md), а также [форматы MTProto](https://core.telegram.org/mtproto/mtproto-transports). Порт не определяет формат, а опыт соседнего узла требует проверки на текущей цели.

<a id="ev-exclusions-1214"></a>

#### Исключения по имени и адресу, 14 декабря 2026 года

[DISC-RU-DIRECT](findings.md#disc-ru-direct) и [PANEL-UI](findings.md#panel-ui). База `a774bc0`, обработка трафика `717272a`, панель `e717873`. Из [статьи о списках доменов](https://vzvbllsxjz.zapret.moe/Zapret/hostlist.md) и [руководства Zapret 2](https://github.com/bol-van/zapret2/blob/master/docs/manual.md) использованы приоритет исключений и поиск по границам доменных меток. Правило по имени не разворачивается в постоянный запрет IP общей площадки.

Раньше «Не трогать» сохраняла адрес, а после смены адреса прежнее имя оставалось допустимой целью. Штатный механизм РФ допускал подбор при неудаче прямого HTTPS. Теперь пользовательский список действует независимо от `R2O_EXCLUDE_RU`. Включённый по умолчанию строгий режим учитывает зоны, список известных имён и российские сети IPv4. Кэш SYN помнит последнее имя сервера, а отложенное событие QUIC может проверить имя того же потока без повторной пробы по IP. При сверке удаляются устаревшие привязки и семейные наблюдения, обновляется файл HTTP-планов. Перечитывание базы РФ использует один снимок с отдельной проверкой его версии у контроллеров IPv4 и IPv6.

**Проверки на ПК**

- Наборы библиотек контроллера и ядра дали 794 и 152 успешных теста. Проверки `user_exclusions`, `groups`, именных TLS и QUIC, сохранения HTTP-планов и восстановления HTTPS прошли. Проверялись запрет подбора и записи, смена адреса, общий адрес, поддомены, похожие имена, комментарии и старый формат файла.
- Пройдены `test-router-exclusions.sh`, `test-router-tg-firewall.sh`, `test-router-keenetic-policy.sh`, `test-router-openwrt-init.sh`, `test-router-platform-rollback.sh` и инициализация `config.default`. Проверки адаптеров использовали локальные сценарии без развёртывания на роутере.
- Chromium проверил выбор домена или IPv6, импорт нескольких TXT с BOM, повторами и кириллицей, отмену при ошибке, отсутствие записи до подтверждения и сохранение. На ширине 320 пикселей проверена независимость карточек. На 1440 пикселях при сворачивании обеих карточек следующий блок поднимается больше чем на 160 пикселей. Проверки истории CPU и Telegram в Node прошли.
- Панель для MIPS LE собрана в профиле `panel-compact` с Zig 0.15.2. После удаления символов и секции `.pdr` размер 1 062 756 байт при лимите 1 100 000. Для контроллера, datapath и панели прошёл `cargo check` под MIPS BE, MIPS LE и ARM64 с musl. Эти проверки не включают линковку или запуск на роутере.

**Ограничения среды**

На чистом `a774bc0` и с правками совпали все 21 сбой тестов datapath и 5 сбоев панели. Среда не разрешает необходимые операции Unix-сокетов, NFQUEUE и rtnetlink. В datapath прошли 529 тестов против 528 до изменений, в панели 19 библиотечных и 38 HTTP-тестов в обеих версиях. Для `test-router-firewall.sh` отсутствует nft и недоступен отдельный сетевой namespace. На Keenetic и OpenWrt остаётся проверить живые правила, повторные соединения, обновление базы РФ под нагрузкой и откат. Если имя ещё не видно или скрыто, гарантированный пропуск до очереди требует пользовательского IP или CIDR.

<a id="ev-panel-keendns"></a>

## Управление через KeenDNS и обратные прокси · 14 декабря 2026

[Находка PANEL-UI](findings.md#panel-ui) · база `e4a4d1b` · исправление `46fd3d0`.

На ПК Chromium 158 обращался к локальному HTTP/HTTPS-прокси. Прокси отправлял запросы в `r2o-panel serve` в режиме Keenetic по HTTP, удалял `Origin` и `Referer`, сохранял доменное имя или заменял `Host` адресом слушателя. Службу заменял скрипт, записывавший принятые команды. Внешнего подключения к роутеру не было.

| Сценарий | На базе | После правки |
| --- | --- | --- |
| Вход без ключа, есть `X-Real-IP`, отсутствует `X-Forwarded-Proto` | Страница и запрос статуса получают 403 | Страница и статус получают 200 |
| Локальный `Host`, утрачен `Origin`, прокси передал `https` или убрал заголовки пересылки | Страница открывается, кнопка обновления базы IP РФ получает 403 | Команда получает 202, вызвана служба |
| Вход по ключу с локальным `Host` без заголовков пересылки | Вход получает 403 | Вход получает 200, HTTPS-сеанс использует `Secure`, `HttpOnly` и `SameSite=Strict` |
| Режим выключен, заголовки пересылки удалены, браузер передал `Sec-Fetch-Site` локальному прокси Keenetic | Страница открывается | Страница получает 403 |

На исправленной сборке отдельные прогоны с IP и тестовым именем в `.localhost` дали по восемь вызовов `lists-refresh` из восьми попыток, включая по два входа с ключом. Проверены также внешний HTTP без ключа и HTTPS с `X-Forwarded-Proto: http` на внутреннем участке. Со страницы другого сайта простой POST и предварительный OPTIONS получили 403, служба не вызывалась. В режиме «Любые сети» панель использует `X-R2O-Origin` как проверку браузерного запроса. При наличии `Origin` их значения должны совпадать. Этот заголовок не заменяет проверку ключа и не разрешает доступ из запрещённой сети.

Прошли `browser.cjs`, шесть проверок CPU и Telegram в Node, семь профильных тестов без стандартных возможностей сборки, проверка описания выпуска и 29 тестов его генерации. Из тестов `r2o-panel` прошли 62, ещё два помечены `ignored`. Пять тестов Telegram на обеих ревизиях завершились с `EPERM` при `UnixListener::bind`. Отдельный прогон без этих пяти прошёл. Собраны статические бинарники панели MIPS32r2 LE (1 063 764 байта после удаления символов и `.pdr`), MIPS32r2 BE и ARM64. На роутерах и в эмуляторе их не запускали.

[Документация KeenDNS](https://support.keenetic.com/peak/kn-2710/en/15884-remote-access-to-local-network-resources-with-dns.html) описывает отдельное веб-приложение. [KeeneticOS 4.2](https://support.keenetic.com/explorer/kn-1613/en/36733-keeneticos-4-2.html) описывает настройку сохранения `Origin`. Из [Quick Tunnel в Zapret Wiki](https://vzvbllsxjz.zapret.moe/cloudflare-quick-tunnel) применено разделение внешнего HTTPS и внутреннего HTTP. Для браузерных команд использована [проверка пользовательского заголовка без разрешения CORS по OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html#employing-custom-request-headers-for-ajaxapi).

На реальном Keenetic остаётся проверить вход через опубликованное веб-приложение из мобильной сети, выполнение команды с ключом и без него, затем отказ после отключения. Фактические заголовки конкретной установки пользователя неизвестны.

<a id="ev-panel-rule-editor"></a>

## Редактор пользовательских исключений · 14 декабря 2026

[Находка PANEL-UI](findings.md#panel-ui) · база `5854cc4` · интерфейс `b09a466`.

В статьях Zapret Wiki [Hostlist](https://vzvbllsxjz.zapret.moe/Zapret/hostlist) и [ipset](https://vzvbllsxjz.zapret.moe/Zapret/ipset) разобраны различия между доменом, IP и диапазоном адресов. Панель показывает область действия правила и отделяет пользовательский список от базы РФ. Формат файла и правила сопоставления определяет прежний код R2O. Для списка и текстового режима используется один черновик. В DOM одновременно находятся до пяти строк. При открытии «Обходов» панель один раз загружает список для счётчика. Опрос статуса не перечитывает файл.

На ПК в Chromium 158 проверены добавление, подсказка о дубликате кириллического домена, ошибка неверного адреса, поиск по комментарию, изменение и удаление строки из результатов поиска, переключение страниц и сохранение отдельных строк комментариев в текстовом режиме. Проверены импорт TXT, отсутствие записи до подтверждения, обновление после «Не трогать» и отображение IPv6 с длинным комментарием при ширине 320, 390, 768 и 1440 пикселей. Отдельно проверены светлая и тёмная темы, сохранение через форму, повторная загрузка страницы и конфликт при внешнем изменении файла. Конфликт сохранил оба введённых поля и внешнюю запись. Вместо службы использован локальный тестовый скрипт.

Прошли 62 теста панели, восемь проверок с `--no-default-features`, шесть тестов Node и 29 проверок генерации заметок. Два теста помечены `ignored`. Пять тестов Telegram с `UnixListener::bind` исключены из повторного запуска после воспроизведения `EPERM` на исходной ревизии. На ПК собраны статические бинарники панели MIPS32r2 LE, MIPS32r2 BE и ARM64. После удаления символов и `.pdr` размер MIPS LE составил 1 067 588 байт, прирост 3 824 байта. Проверка на физическом роутере не проводилась.

<a id="ev-panel-login-change"></a>

## Смена способа входа через KeenDNS · 14 декабря 2026

[Находка PANEL-UI](findings.md#panel-ui) · база `0d4755e` · панель `c33fd06`.

На ПК через локальный прокси на исходной версии воспроизведён `403` с JSON «Доступ к панели из этой сети закрыт» после выключения режима «Доступ из любых сетей». Результат одинаков с прежним сеансом по ключу и без ключа. Переключатель удалял настройку всего режима. Отдельно воспроизведён `403` при действующем старом пароле KeenDNS, когда локальный прокси заменял `Host` адресом панели, передавал правильное имя в `X-Forwarded-Host` и убирал `Origin`.

- В Chromium на ширине 320 пикселей проверены отмена, подтверждение риска, переход на вход без ключа, выдача нового ключа и повторная авторизация. Через HTTP проверены отклонение смены через прокси, сохранение доступа с прежней cookie и без неё при снятии ключа, отказ по старой cookie и старому ключу после включения нового. После полного отключения браузер получает `403` с HTML без кэширования, API сохраняет `403` с JSON. После повторного включения из LAN тот же запрос страницы с прежней cookie получил `200` в режиме без ключа.
- В Chromium с локальным обратным прокси проверены восемь вариантов входа по HTTP и HTTPS с ключом и без него. Тестовая служба получила восемь команд обновления списков. Для старого пароля KeenDNS при замене `Host` и отсутствии `Origin` вход вернул `200`, команда `202`. Чужое имя и отключённый пароль дали `403`. В тесте на TCP отдельно проверены запрет повторяющихся заголовков, несовпадающий источник страницы и запрос с другого сайта. Доверие к имени ограничено локальным соединением роутера, адресом слушателя и точным совпадением с сохранённым именем. Полевой сценарий с реальными заголовками KeenDNS и доступом из мобильной сети остаётся открытым.
- Прошли `browser.cjs`, 9 тестов Node, 63 теста панели, 9 профильных проверок без стандартных функций сборки, `cargo fmt --all --check`, проверка фрагмента выпуска и 29 тестов генератора. Два теста помечены `ignored`. Пять тестов Telegram на обеих ревизиях завершились с `EPERM` при `UnixListener::bind`, повторный прогон без них прошёл.
- Собраны статические бинарники панели MIPS32r2 LE, MIPS32r2 BE и ARM64. Размер MIPS LE после удаления символов и `.pdr` составил 1 070 308 байт, прирост к предыдущему измерению 2 720 байт. На роутерах и в эмуляторе сборки не запускались.

В [Quick Tunnel из Zapret Wiki](https://vzvbllsxjz.zapret.moe/cloudflare-quick-tunnel) и [справке KeenDNS](https://support.keenetic.com/peak/kn-2710/en/15884-remote-access-to-local-network-resources-with-dns.html) публикация веб-приложения отделена от локальной службы. Изменение ключа R2O сохраняет выбранную область доступа и завершает прежние сеансы согласно [рекомендациям OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#renew-the-session-id-after-any-privilege-level-change).

<a id="ev-panel-access-repair"></a>

## Перенос доступа и проверка панели при обновлении · 14 декабря 2026

[Находка PANEL-UI](findings.md#panel-ui) · база `2d24eab` · панель `34631bd` · менеджер `7ee6c0f`.

На исходной версии на ПК валидный `state/panel-access.json` с правами `640`, `644` или `777` приводил к `403` в прямом HTTP и через локальный прокси. С правами `600` тот же файл давал `200` в режиме без ключа. Отказ воспроизводился также с BOM и служебным полем `enabled: true`. Отдельно `update-ping-panel` возвращал ошибку при включённом ключе, так как запрос без cookie к `/api/update` получал `401`. В полевом сообщении есть `403` через KeenDNS и SSTP. Исходный файл, его права и факт отката на роутере неизвестны.

- Автоматическое ограничение прав применяется к `640` и `644` только после проверки записи, владельца, каталога и ссылок. Панель меняет права по открытому дескриптору и проверяет результат. Права записи для других пользователей, ссылка, противоречивые поля и отсутствующий хеш при запросе входа с ключом не дают доступ. Проверены повторное чтение и вход без перезапуска, отказ записи, двойная отправка и смена ключа.
- В интерактивном терминале на ПК проверены диагностика и восстановление через `r2o-manager exec` на установленном тестовом выпуске. При подтверждении панель создала новый ключ и файл `600` с хешем, с ним прошли вход через HTTPS-прокси и прямой вход. Отмена, отсутствие терминала и небезопасный каталог не изменили настройку. После удаления cookie в Chromium вызов входа из уведомления восстановил опрос исходной вкладки без перезагрузки.
- В `scripts/test-router-update-panel-restart.py` проверены перезапуск после SIGKILL при откате, сохранение списка VPN и отдельно вход из любых сетей с ключом. Новый процесс запросил ключ повторно. Менеджер принял `200` и `401` с маркером панели, отклонил обычный `401`, маркер в теле и `403`. Повторный запуск во время активации вернул `409`.
- Прошли 65 тестов панели, 11 профильных тестов без стандартных функций сборки, 82 запуска тестов менеджера, 9 проверок Node, `browser.cjs` со снимками и 29 проверок заметок выпуска. Два теста панели помечены `ignored`. Локально исключены пять тестов с недоступным `UnixListener::bind`. Собраны статические бинарники панели MIPS32r2 LE и BE и ARM64. Размер MIPS LE после удаления символов и `.pdr` составил 1 079 988 байт при лимите 1 100 000. Проверки через настоящий домен KeenDNS, туннель SSTP, эмулятор и физический роутер не проводились.

Публикацию сервиса и адрес клиента проверяли раздельно по [Quick Tunnel из Zapret Wiki](https://vzvbllsxjz.zapret.moe/cloudflare-quick-tunnel), [KeenDNS](https://support.keenetic.com/peak/kn-2710/en/15884-remote-access-to-local-network-resources-with-dns.html) и [SSTP VPN Server](https://support.keenetic.com/runner-4g/kn-2211/en/19090-sstp-vpn-server.html). Для небезопасных настроек сохранён [отказ по умолчанию](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html#deny-by-default).

<a id="ev-panel-access-size"></a>

### Размер панели и восстановление доступа в QEMU

[Находка PANEL-UI](findings.md#panel-ui) · база `172e4ee` · исправление `aa580bd`.

[Прогон CI](https://github.com/t0fox/r2o/actions/runs/49344677969) превысил лимит только для `mipsel-openwrt-musl`. На ПК с тем же OpenWrt SDK 25.12.5 и Rust nightly 2026-10-17 воспроизведено 1 108 720 байт. После перехода с форматирования `Value` на штатную сериализацию JSON и сравнение полей рецепта получилось 1 100 528 байт. Без недоступного на этом ABI обработчика старого пароля KeenDNS получилось 1 096 432 байта. Предел 1 100 000 байт и параметры сборки сохранены.

- На ПК пройдены 66 тестов панели, 15 профильных проверок без стандартных функций сборки, 82 теста менеджера, два сценария отката и 29 проверок заметок о выпуске. Отдельно проверены различия областей рецепта, совместимость строкового и числового порта в истории и отказ в доступе через прокси по умолчанию. Пять тестов с Unix-сокетами недоступны на этом стенде, два теста штатно помечены `ignored`.
- В QEMU 24Kc проверены панель OpenWrt MIPSEL, статические MIPS LE и BE с адаптером Keenetic (1 074 276 и 1 403 896 байт). В каждой сборке проверены `--self-check`, смена прав `644` на `600`, отказ при символьной ссылке и отсутствии терминала, подтверждённая замена повреждённой записи, вход через прокси и напрямую, недействительность старого сеанса после смены ключа. Для общей сборки ARM64 musl проверен `--self-check` в QEMU.
- Реальные KeenDNS и SSTP на оборудовании в этой серии не проверялись.

<a id="ev-panel-monitor"></a>

### Обзор через KeenDNS и VPN · 15 декабря 2026

[Находка PANEL-UI](findings.md#panel-ui) · база `11fba10` · панель `ff82754`.

На ПК через локальный HTTPS-прокси с заменой `Host` на адрес слушателя, без `Origin` и с `X-Real-IP` на запросе страницы исходная панель вернула `403`. При выключенных режимах исправленная панель на Keenetic вернула `200` и ограниченный обзор. Отсутствие заголовков пересылки у локального прокси не даёт прав LAN. В режиме «Доступ из любых сетей» панель использует адрес TCP-узла на всех этапах входа. Ранее часть запросов с заголовками прокси не имела привязки к узлу, поэтому последующий запрос без этих заголовков терял сеанс.

- В Chromium на ширинах 360 и 1280 пикселей ссылка `/#diagnostics` открыла обзор. Из API запрашивался только `/api/status`. Запрос запуска вернул `403`. С включённым доступом по ключу проверены HTTPS и HTTP по доменному имени. При входе без ключа и с ключом команда дошла до штатного отказа `409` для `MODE=off`. После записи `null` команды вновь получили `403`, открытая вкладка вернулась к обзору. Старый пароль KeenDNS по-прежнему требует HTTPS.
- В Rust проверены приватные IPv4, CGNAT, IPv6 ULA, запрет публичных адресов для обзора, явный список VPN, некорректная запись, недоступность управляющих запросов, отсутствие доменов, каталога и идентификаторов процессов в снимке. На ПК прошли 67 тестов панели, 12 выбранных тестов без стандартных функций сборки, 9 тестов Node, проверки форматирования и сборки с запретом предупреждений. Пять тестов с Unix-сокетами недоступны на этом стенде из-за `EPERM`. Перезапуск во время отката проверен со списком VPN и с ключом для любых сетей.
- В QEMU проверены `--self-check` и HTTP для Keenetic MIPS LE и BE на 24Kc, ARM64 и OpenWrt MIPSEL. Сценарий включает запрос без ключа, вход, снятие заголовков прокси, управление без ключа и отключение режима с прежней cookie. В OpenWrt внешний просмотр при выключенном доступе остался закрыт. Панель OpenWrt MIPSEL заняла 1 096 432 байта при лимите 1 100 000.
- На оборудовании предстоит проверить проксирование к самому роутеру в KeenDNS, доступ через SSTP с отдельным пулом и фактическую передачу cookie и заголовков при изменении прав.

Публикация приложения и право управления разделены по [Quick Tunnel из Zapret Wiki](https://vzvbllsxjz.zapret.moe/cloudflare-quick-tunnel), [KeenDNS](https://support.keenetic.com/peak/kn-2710/en/15884-remote-access-to-local-network-resources-with-dns.html) и [SSTP](https://support.keenetic.com/runner-4g/kn-2211/en/19090-sstp-vpn-server.html). В [SmartDNS Manager v0.9.13](https://github.com/shurshick/SmartDNS_Manager/blob/554c72abbc83a332f672382ea7ba857c0006066f/manager/src/server.c#L287-L304) режим прокси снимает привязку к локальному адресу при сохранении проверки источника команд. В R2O для просмотра действует отдельный список разрешённых запросов на сервере согласно [рекомендациям OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).

<a id="ev-sources"></a>

## Происхождение записей

SHA-256 рассчитан по содержимому исходного Git-объекта до переноса. Идентификаторы разделов сохраняются при дальнейших правках.

<a id="src-cm"></a>

- **CM** · `cold-matrix-2026-12-07.md`, SHA-256 `8b4e01fcbd95be9e4c942f004d17de82a47773f9a00e183d37916bcae80cfd31`.

<a id="src-gt"></a>

- **GT** · `group-transfer-live-2026-12-08.md`, SHA-256 `f09c3959bfca3d07bac32cc2e48302e39761864343c4148ed51f6ee7492b1609`.

<a id="src-kp"></a>

- **KP** · `keenetic-offload-acceptance.md`, SHA-256 `29e2c2cd22774dcf89b7d11d77096e011a9514a6ba71bfc3c0f675308a912129`.

<a id="src-nf"></a>

- **NF** · `nfqueue-cpu-memory-2026-12-09.md`, SHA-256 `1e269fbc2d06fa4bea94caa90a78aefcdba513f8ac34dbb19d7196e4e81b1e00`.

<a id="src-pl"></a>

- **PL** · `router-platform-validation.md`, SHA-256 `6c66e0a4e0dd1197d2ee591fef5c824595d6bfa969991a1961bd2acc99c2b54f`.

<a id="src-w2"></a>

- **W2** · `zapret-wiki-2026-12-deep.md`, SHA-256 `64223ffe34a769c5883ef0b12ea5262fd820939df25e7730890ff06403d213d7`.

<a id="src-w1"></a>

- **W1** · `zapret-wiki-2026-12.md`, SHA-256 `fd8e84c7d5846703f9a0abe74a2ad9239a0b19d31aa24358c0ea4d03ef802f4c`.

<a id="ev-wiki-index"></a>

## Указатель Wiki

Исторические комментарии к отдельным статьям сохранены в [W1-35](#ev-w1-35), [W2-18](#ev-w2-18) и [W2-51](#ev-w2-51). Используйте Markdown-адреса из единого перечня.

- [DPI/browser-ja4-fingerprint-block](https://vzvbllsxjz.zapret.moe/DPI/browser-ja4-fingerprint-block.md)
- [DPI/chrome-cnsa-flag-bypass](https://vzvbllsxjz.zapret.moe/DPI/chrome-cnsa-flag-bypass.md)
- [DPI/curl-impersonate](https://vzvbllsxjz.zapret.moe/DPI/curl-impersonate.md)
- [DPI/DPI](https://vzvbllsxjz.zapret.moe/DPI/DPI.md)
- [DPI/dpi-analysis-pipeline](https://vzvbllsxjz.zapret.moe/DPI/dpi-analysis-pipeline.md)
- [DPI/gemini-tls-drop-claim-check-october-2026](https://vzvbllsxjz.zapret.moe/DPI/gemini-tls-drop-claim-check-october-2026.md)
- [DPI/ggc-googlevideo-how-it-works](https://vzvbllsxjz.zapret.moe/DPI/ggc-googlevideo-how-it-works.md)
- [DPI/google-dns-8888-block-july-2026](https://vzvbllsxjz.zapret.moe/DPI/google-dns-8888-block-july-2026.md)
- [DPI/googlevideo-pcap-analysis-ttk-october-2026](https://vzvbllsxjz.zapret.moe/DPI/googlevideo-pcap-analysis-ttk-october-2026.md)
- [DPI/nextdns-doh-sni-block-october-2026](https://vzvbllsxjz.zapret.moe/DPI/nextdns-doh-sni-block-october-2026.md)
- [DPI/nsdi-domain-removal-2026](https://vzvbllsxjz.zapret.moe/DPI/nsdi-domain-removal-2026.md)
- [DPI/rdp-ecodpi](https://vzvbllsxjz.zapret.moe/DPI/rdp-ecodpi.md)
- [DPI/rkn-tan-ne-strashnaya-oktyabr-2026](https://vzvbllsxjz.zapret.moe/DPI/rkn-tan-ne-strashnaya-oktyabr-2026.md)
- [DPI/subnet-whitelist-blocking-2026](https://vzvbllsxjz.zapret.moe/DPI/subnet-whitelist-blocking-2026.md)
- [DPI/tspu-disable-quic-chrome](https://vzvbllsxjz.zapret.moe/DPI/tspu-disable-quic-chrome.md)
- [DPI/tspu-dns-nsdi-dnat-august-2026](https://vzvbllsxjz.zapret.moe/DPI/tspu-dns-nsdi-dnat-august-2026.md)
- [DPI/tspu-false-blocks-june-2026](https://vzvbllsxjz.zapret.moe/DPI/tspu-false-blocks-june-2026.md)
- [DPI/tspu-inspectors-checkers-2026](https://vzvbllsxjz.zapret.moe/DPI/tspu-inspectors-checkers-2026.md)
- [DPI/tspu-tls-ip-filter-tcp-window-october-2026](https://vzvbllsxjz.zapret.moe/DPI/tspu-tls-ip-filter-tcp-window-october-2026.md)
- [DPI/tspu-whitelist-cloudflare-june-2026](https://vzvbllsxjz.zapret.moe/DPI/tspu-whitelist-cloudflare-june-2026.md)
- [DPI/ttk-youtube-ggc-october-2026](https://vzvbllsxjz.zapret.moe/DPI/ttk-youtube-ggc-october-2026.md)
- [DPI/vps-full-ip-block-tspu-november-2026](https://vzvbllsxjz.zapret.moe/DPI/vps-full-ip-block-tspu-november-2026.md)
- [mtproxy/ja4-sni-client-side](https://vzvbllsxjz.zapret.moe/mtproxy/ja4-sni-client-side.md)
- [mtproxy/telegram-wss-limits](https://vzvbllsxjz.zapret.moe/mtproxy/telegram-wss-limits.md)
- [mtproxy/telegram-wss-transport](https://vzvbllsxjz.zapret.moe/mtproxy/telegram-wss-transport.md)
- [VLESS/dpi-tls-june-2026](https://vzvbllsxjz.zapret.moe/VLESS/dpi-tls-june-2026.md)
- [Zapret/Blockcheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md)
- [Zapret/discord](https://vzvbllsxjz.zapret.moe/Zapret/discord.md)
- [Zapret/hostlist](https://vzvbllsxjz.zapret.moe/Zapret/hostlist.md)
- [Zapret/ipset](https://vzvbllsxjz.zapret.moe/Zapret/ipset.md)
- [Zapret/manual/zapret2_02](https://vzvbllsxjz.zapret.moe/Zapret/manual/zapret2_02.md)
- [Zapret/mtproto/05-censorship](https://vzvbllsxjz.zapret.moe/Zapret/mtproto/05-censorship.md)
- [Zapret/mtproto/10-telemt-logs-dpi](https://vzvbllsxjz.zapret.moe/Zapret/mtproto/10-telemt-logs-dpi.md)
- [Zapret/telegram-calls](https://vzvbllsxjz.zapret.moe/Zapret/telegram-calls.md)
- [Zapret/ToDo/preset_discord_media_stun](https://vzvbllsxjz.zapret.moe/Zapret/ToDo/preset_discord_media_stun.md)
- [Zapret/wssize](https://vzvbllsxjz.zapret.moe/Zapret/wssize.md)
- [Zapret/youtube](https://vzvbllsxjz.zapret.moe/Zapret/youtube.md)
- [Zapret/zapret-22-stable-october-2026](https://vzvbllsxjz.zapret.moe/Zapret/zapret-22-stable-october-2026.md)
- [Zapret/Zapret-v72.2](https://vzvbllsxjz.zapret.moe/Zapret/Zapret-v72.2.md)
- [Zapret2/desync/fake](https://vzvbllsxjz.zapret.moe/Zapret2/desync/fake.md)
- [Zapret2/desync/multidisorder](https://vzvbllsxjz.zapret.moe/Zapret2/desync/multidisorder.md)
- [Zapret2/desync/multisplit](https://vzvbllsxjz.zapret.moe/Zapret2/desync/multisplit.md)
- [Zapret2/desync/oob](https://vzvbllsxjz.zapret.moe/Zapret2/desync/oob.md)
- [Zapret2/desync/syndata](https://vzvbllsxjz.zapret.moe/Zapret2/desync/syndata.md)
- [Zapret2/desync/tcpseg](https://vzvbllsxjz.zapret.moe/Zapret2/desync/tcpseg.md)
- [Zapret2/filter](https://vzvbllsxjz.zapret.moe/Zapret2/filter.md)
- [Zapret2/out-range](https://vzvbllsxjz.zapret.moe/Zapret2/out-range.md)
- [Zapret2/payload](https://vzvbllsxjz.zapret.moe/Zapret2/payload.md)
- [Zapret2/profile-independence](https://vzvbllsxjz.zapret.moe/Zapret2/profile-independence.md)
- [Zapret2/ts-and-fooling](https://vzvbllsxjz.zapret.moe/Zapret2/ts-and-fooling.md)
- [Zapret2/verify-strategy](https://vzvbllsxjz.zapret.moe/Zapret2/verify-strategy.md)

<a id="ev-discord-client-flow"></a>

### CLS-37 · Discord stream: ответы старого UDP-потока не доказывают новый

12 декабря каталог был очищен, после чего открывался Discord-стрим. Новый клиентский UDP-поток `192.168.1.216:50621/50622` к `104.29.146.42:19325` не получал ответов, при этом старый поток `192.168.1.216:56096` к тому же серверу имел ответы. `r2o_voice_flow_has_server_replies` сравнивала только клиентский IP, сервер и серверный порт, поэтому считала новый поток доступным и не устанавливала временный голосовой план.

Исправление добавляет в проверку клиентский порт: в журнале появились `Discord Discovery повторяемо обрывался после 0 ответов; временный адресный план поставлен`, затем `Ответ Discord Discovery подтверждён: точный для 104.29.146.42:19325`. В том же холодном прогоне видео появилось примерно через 1–2 минуты; отдельного плана `latency.discord.media` в пустом каталоге не было, поэтому сокращение полного холодного старта до 2–3 секунд этим изменением не подтверждено. После восстановления тёплого каталога стрим открывался сразу.

Для `*.discord.media` добавлен перенос подтверждённого TLS-плана между обычной формой TLS 1.3 и ECH. Юнит-тест `discord_media_plan_bridges_a_modern_binding_to_an_ech_latency_target` проходит. После удаления точной привязки `latency.discord.media` браузерный запрос получил HTTP 520, то есть TLS завершился, но это не доказывает сокращение холодного Discord-стрима: нужна полевая проверка на авторизованном клиенте.

Проверка: `voice_flow_reply_check_is_scoped_to_the_same_client_port`, `discord_media_plan_bridges_a_modern_binding_to_an_ech_latency_target`; запись трафика 16:01:28–16:03:25, `discord-cold2.pcap`; журнал контроллера после `clear-found`.

<a id="ev-discord-stream-38"></a>

### CLS-38 · Discord stream: discovery-only привязка на первый пакет и SYN preflight RTC-узлов

[Находка DISC-DISCORD-ROLE](findings.md#disc-discord-role). Изучены статьи Zapret Wiki [Zapret/discord](https://vzvbllsxjz.zapret.moe/Zapret/discord.md), [preset_discord_media_stun](https://vzvbllsxjz.zapret.moe/Zapret/ToDo/preset_discord_media_stun.md) и [verify-strategy](https://vzvbllsxjz.zapret.moe/Zapret2/verify-strategy.md). Применённые принципы: для `discord.media` нужен fake/desync на первом рукопожатии нового соединения; ТСПУ запоминает уже начатое соединение, поэтому смена стратегии и повторное использование потока не помогают; STUN/Discovery пробивается fake-пакетом, а проверять результат нужно в самом приложении после полного перезапуска и нового соединения.

14 декабря каталог очищен штатным `S99r2o clear-found`, затем выполнен холодный прогон Discord Desktop с входом в голосовой канал и запуском демонстрации экрана. До исправления Go Live занимал 60 158,3 мс, после первого исправления TCP — 34 855,8 мс: клиент получал задержку на SYN к `c-ams20-0396c18c.discord.media:443`, который удерживался ранним TCP-preflight без плана, а первый `Discovery` к стримовому серверу уходил без discovery-only плана и ждал 10-секундного таймаута перед переподключением. В контроллере добавлена дикая discovery-only привязка для клиента с голосовым потоком 50000–50099, ограниченная портами 19294–19344 и только запросами Discord IP Discovery; она ставится до первого пакета, продлевается, пока голосовой поток жив, и не затрагивает голосовой endpoint. В datapath ранний TCP-preflight больше не удерживает SYN узлов `*.discord.media`, поэтому SYN endpoint-проба выбирает подтверждённый медиаплан; discovery-only план переприменяется на повторных запросах, если ответ ещё не пришёл.

Полевые результаты после развёртывания ARM64-сборок на Keenetic (`r2o-20261214-1436-949ece2-49310902262`, контроллер 9 169 840 байт, datapath 1 946 344 байта): `golive-start` в `libdiscord.log` показал `cold=true total=1794.4 ms`, `net_ms=1247.7`, `client_ms=546.8`, `d_probe_wait_and_dial=281.8`, `d_voice_ip_discovery=66.3`, `first RTP` отправлен через 1 794,4 мс после клика. В журнале контроллера первый же Discovery к `104.29.153.254:19337`, `104.29.153.140:19306` и `104.29.153.179:19309` получил план `52564401b80cf287b16047037cf8dc8a` с trial `aa872ee33198df4cedc468fc42897b8e`, ответы пришли через 15–16 мс, после чего сохранены точные endpoint-привязки. SYN к `c-ams08-b5ffdbb1.discord.media:8443` и `c-ams19-3fbc5fee.discord.media:2053` получили временные планы и ServerHello через 13–15 мс; 10-секундных ошибок IP Discovery и чёрного экрана у зрителя не было. Пользователь подтвердил, что стрим появился без задержки.

Проверки: `cargo check -p r2o-datapath --tests --target aarch64-unknown-linux-musl`, `cargo check -p r2o-controller --tests --target aarch64-unknown-linux-musl`, юнит-тесты `дикий_stream_план_применяется_только_к_discovery_на_стримовых_портах`, `rtc_discovery_узел_не_удерживается_ранним_tcp_preflight`, `alternate_syn_probe_requires_discord_rtc_and_yields_to_a_named_plan`, `voice_proof_matches_target`; полевой холодный прогон ARM64 на Keenetic 14 декабря 2026, 19:00 UTC. MIPSEL-сборка и эмуляция в этом прогоне не проверялись.

<a id="ev-discord-voice-39"></a>

### CLS-39 · Discord voice: discovery-only план до первого IP Discovery

[Находка DISC-DISCORD-ROLE](findings.md#disc-discord-role). Дополнительно изучены статьи Zapret Wiki [Zapret/discord](https://vzvbllsxjz.zapret.moe/Zapret/discord.md), [Zapret2/desync/fake](https://vzvbllsxjz.zapret.moe/Zapret2/desync/fake.md) и [Zapret2/filter](https://vzvbllsxjz.zapret.moe/Zapret2/filter.md). Применённые принципы: `fake` ставится перед оригиналом на первом пакете нового рукопожатия и получает fooling (испорченный заголовок), чтобы DPI увидел обманку раньше настоящего запроса, а сервер отбросил её; ТСПУ запоминает уже начатый поток, поэтому план, поставленный после первого Discovery, не спасает этот поток; фильтр RTC-медиа должен опираться на порты и точную сигнатуру 74-байтового Discord IP Discovery, не затрагивая обычные STUN и RTP.

14 декабря в контроллер добавлена дикая discovery-only привязка, которая ставится для IPv4-клиента по ClientHello RTC WebSocket `*.discord.media` ещё до первого UDP Discovery и удерживается при активном голосовом потоке или в течение 15 с после RTC WebSocket. В datapath привязка применяется только к точным Discord IP Discovery на голосовых портах 50000–50099 и стримовых 19294–19344; подтверждение принимает оба диапазона, сохраняет точную endpoint-привязку и оставляет дикую привязку активной для следующих потоков. Обычные STUN-запросы, RTP и прочие порты не затрагиваются.

Полевой прогон выполнен на OpenWrt 25.12.6 (Cudy WBR3000UAX v1, `aarch64-openwrt-musl`; уточнение: в CLS-38 платформа этого же роутера была ошибочно названа Keenetic). После развёртывания сборки `r2o-20261214-1924-voice-wildcard` (контроллер 9 172 912 байт, stripped datapath 1 945 752 байта) и однократного `S99r2o clear-found` в 19:33:24 UTC новый голосовой поток `192.168.1.216:60844/60846 → 35.214.160.213:50001` получил временный план `5256440119c77861a2fdf21e278b816d` (trial `a3356b1bf5e3e37cc6942372ceb02fa8`) на первые же пакеты обоих сокетов. Ответ Discord Discovery подтверждён через 83 мс после исполнения плана; по `libdiscord.log` `IP discovery done` занял 87 мс с первой попытки, медиатранспорт готов через 147 мс, состояние `connected` наступило через 211 мс после `identifying`. В том же прогоне стрим `104.29.153.229:19301` получил тот же план на первые Discovery, состояние `connected` наступило через 1 439 мс после `go live: start requested` (в том числе 971 мс внутренней задержки Discord до открытия потокового соединения), после чего сохранена точная endpoint-привязка `104.29.153.229:19301`. 10-секундных таймаутов и регрессии обычного voice join не наблюдалось; пользователь подтвердил, что голос зашёл мгновенно. Ветка установки привязки именно по ClientHello проверена юнит-тестом: в этом полевом прогоне временная привязка уже была активна после предыдущего переподключения и применилась к первому же Discovery нового потока. Отдельный прогон с полностью пустым каталогом и без активной временной привязки на момент входа в голос не снимался.

Проверки: `cargo fmt --all`, `cargo check -p r2o-core --tests --target aarch64-unknown-linux-musl`, `cargo check -p r2o-datapath --tests --target aarch64-unknown-linux-musl`, `cargo check -p r2o-controller --tests --target aarch64-unknown-linux-musl`; на ПК запущен тест `stun::tests::discord_rtc_media_ports_include_voice_and_stream_ranges` (2 passed в `stun::tests`); добавлены тесты `дикий_rtc_план_применяется_только_к_discovery_на_голосовых_и_стримовых_портах`, `rtc_websocket_hello_ставит_дикий_план_до_первого_discovery`, расширена проверка `подтверждение_voice_игнорирует_клиентский_порт_но_сверяет_серверную_точку`. MIPSEL-сборка и эмуляция в этом прогоне не проверялись.
