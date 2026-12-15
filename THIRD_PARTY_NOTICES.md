# Сведения о стороннем коде

R2O распространяется по [AGPL-3.0-only](LICENSE). Сторонние компоненты,
заимствованные данные и ресурсы сохраняют исходные условия и уведомления.
Для ранее опубликованных по MIT материалов R2O сохранён
[текст первоначальной лицензии и уведомление](docs/licenses/r2o-prior-mit.txt).

## Адаптированные сетевые компоненты

Адаптации охватывают чтение журналов DNS, проверки раннего RST и отсутствия
HTTP-ответа, обработку TLS без SNI, приостановку ускорения fw4, FastNAT и PPE,
проверки маршрутов, правила DNS и raw UDP, покрытие NFQUEUE, обработку позднего
STUN и восстановление исключений firewall на Keenetic.

[MIT, Copyright (c) 2026 Necronicle](docs/licenses/traffic-components-mit.txt).

Совместимая преамбула прямого WireGuard в `crates/r2o-warp/src/wireguard.rs`
использует формат пакетов из [z2OW, ревизия `fb55d0a`](https://github.com/t0fox/z2OW/blob/fb55d0a280a6276413da4c508b6cc8a60e09088b/z2k-warpd/internal/transport/wg/bind.go).
Сохранено уведомление [MIT, Copyright (c) 2026 Necronicle](docs/licenses/traffic-components-mit.txt).

## Telegram MTProto/WSS-прокси

- Источник: [`t0fox/z2kOW`](https://github.com/t0fox/z2kOW), каталог
  `platform/openwrt/tg-proxy/`.
- Проверенный HEAD донора: `9fc14bb67c3147b51d6d022575c9bba8f8f9ed2d`.
- Последний коммит, изменявший сам Telegram crate: `733cad48931dc81b9019eb7253cea710dbf7c9b0`.
- Заимствованный код: MIT, Copyright (c) 2026 valnesfjord. Текущий crate R2O
  распространяется в составе проекта под AGPL-3.0-only.
- Полный текст лицензии сохранён в [`crates/r2o-telegram/LICENSE`](crates/r2o-telegram/LICENSE).
- Сервер и входы Telegram основаны на
  [valnesfjord/tg-ws-proxy-rs v2.8.2](https://github.com/valnesfjord/tg-ws-proxy-rs/tree/v2.8.2),
  коммит 02a82961a4588882f8604f50df781e5918997c32. Лицензия импорта сохранена
  в [vendor/tg-ws-proxy-rs/LICENSE](vendor/tg-ws-proxy-rs/LICENSE).

Rust-алгоритмы прокси и его тестовые сценарии перенесены из этого crate.
В `r2o` изменены имя пакета и исполняемого файла, пути состояния и интерфейс
платформенного адаптера; дополнительно сохранены модули локальной идентичности
и прямого Meta DNS. Исходный репозиторий и его рабочая копия не изменялись.

Панель формирует QR-коды библиотекой
[QR Code generator v1.8.0](https://www.nayuki.io/page/qr-code-generator-library).
Сохранено уведомление [MIT, Copyright (c) Project Nayuki](docs/licenses/qrcodegen.txt).

## Локальные зависимости Cargo

В [корневом манифесте](Cargo.toml) раздел `[patch.crates-io]` выбирает локальные копии трёх библиотек. Для проверки конкретной сборки сопоставьте [Cargo.lock](Cargo.lock) с манифестами этой ревизии.

| Компонент | Версия в локальной копии | Лицензия по манифесту |
| --- | --- | --- |
| [quinn](vendor/quinn/Cargo.toml) | 0.11.12 | [MIT](vendor/quinn/LICENSE-MIT) или [Apache-2.0](vendor/quinn/LICENSE-APACHE) |
| [quinn-proto](vendor/quinn-proto/Cargo.toml) | 0.11.19 | [MIT](vendor/quinn-proto/LICENSE-MIT) или [Apache-2.0](vendor/quinn-proto/LICENSE-APACHE) |
| [rustls](vendor/rustls/Cargo.toml) | 0.23.43 | [Apache-2.0](vendor/rustls/LICENSE-APACHE), [ISC](vendor/rustls/LICENSE-ISC) или [MIT](vendor/rustls/LICENSE-MIT) |
| [tg-ws-proxy-rs](vendor/tg-ws-proxy-rs/R2O.md) | 2.8.2 | [MIT](vendor/tg-ws-proxy-rs/LICENSE) |

[Модуль Telegram](crates/r2o-telegram/Cargo.toml) подключает четвёртую библиотеку напрямую по пути. [Скрипт упаковки](scripts/package-release.sh) кладёт `LICENSE` и `THIRD_PARTY_NOTICES.md` в корень основного архива, тексты лицензий в `router/licenses/`. При наличии подготовленного [списка уведомлений Cargo](scripts/cargo-release-notices.py) он попадает туда как `cargo-licenses.txt.gz`. Ссылки на манифесты в этом документе открываются в дереве исходников.

## Cloudflare Worker для Telegram

- [`docs/telegram-cloudflare/worker.js`](docs/telegram-cloudflare/worker.js) —
  адаптирован из D2O, исходная ревизия `267d719f1ff1fa7f631c0171ced6b3f3adab3459`,
  путь `telegram/cloudflare/worker.js`, blob `e600ab7fda2092a7d4727e9c682f38c13d4255a4`.
- Исходник основан на [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy/blob/main/docs/EN/CfWorker.md), MIT, Copyright (c) 2026 Flowseal.
  Полное уведомление сохранено в самом JS-файле.
- Скриншоты в [инструкции Worker](docs/telegram-cloudflare/README.md) подключены по исходным ссылкам
  из [руководства Flowseal](https://github.com/Flowseal/tg-ws-proxy/blob/main/docs/RU/CfWorker.md);
  [лицензия источника](https://github.com/Flowseal/tg-ws-proxy/blob/main/LICENSE) — MIT.
- Worker развёртывается пользователем отдельно; в сборку роутера он не включается.

## Сохранённые профили и открытый ключ

- Исходный репозиторий: `t0fox/r2o`, ревизия
  `ba61bba8ab6355b4a550762b4a47cd3bc6f93673`.
- Историческая ревизия указана для происхождения ресурсов и фикстур.
  В доступном описании этой ревизии отдельная лицензия профилей не указана.
- TLS 1.2 профиль в `crates/r2o-controller/src/profiles/legacy.hex` — сохранённый
  сетевой снимок с его исходным комментарием и ограничениями; fixture
  `crates/r2o-controller/tests/fixtures/legacy-youtube-c.bin` получен из C
  `r2o_hello_from_profile` для побайтного сравнения. C исходники в Rust crate
  не включены.
- TLS 1.3 профиль в `crates/r2o-controller/src/profiles/modern.hex` — сохранённый
  сетевой снимок из `core/profiles/modern.hex` той же ревизии. C собирает
  ClientHello через `r2o_hello_from_profile(R2O_SHAPE_MODERN, ...)`; Rust
  сохраняет снимок, подставляет SNI и пересчитывает вложенные длины. Исходник
  профиля содержит сведения о происхождении и точке замены SNI.
- `crates/r2o-manager/release-public.pem` сохраняет открытый ключ выпуска
  Ed25519 из указанного обновлятора r2o, чтобы Rust-клиент использовал прежний
  корень доверия. Соответствующий закрытый ключ в репозитории отсутствует.

## QUIC-проба с ограничением TTL

- Источник байтов: `t0fox/d2o`, ревизия `eb848976`, файл
  `core/profiles/quic_arms.h`, массив `quic_donor_blob_0` (`quic5`).
- Комментарий исходного файла указывает происхождение образца из `z2k`, коммит
  `e9a3913`, каталог `files/fake`.
- Точный образец из 1200 байт сохранён в
  `crates/r2o-core/src/quic/quic_ttl_probe.bin`; SHA-256:
  `a7ea947b0efe4690b91f6180ff16c0f750443901f0f6310d94dca9f0b8606dac`.
- Сопроводительный `THIRD_PARTY_NOTICES.md` той же ревизии относит исходные
  1200-байтовые образцы к материалу z2k под лицензией
  [MIT, Copyright (c) 2026 Necronicle](docs/licenses/traffic-components-mit.txt).

## Резервные образцы QUIC

- Источник: тот же набор донора из коммита `e9a3913`, файл
  `core/profiles/quic_arms.h`; сохранены массивы `quic_donor_blob_1` и
  `quic_donor_blob_2` без изменения байтов.
- Образец `quic_default.bin` точно повторяет 620-байтовый `default_blob` из
  `core/quicarms.c`: первый байт `0x40`, остальные байты нулевые.
- Файлы находятся в `crates/r2o-core/src/quic/`.

| Файл | Размер | SHA-256 |
|---|---:|---|
| `quic_google.bin` | 1200 байт | `f4589c57749f956bb30538197a521d7005f8b0a8723b4707e72405e51ddac50a` |
| `quic_rutracker.bin` | 1200 байт | `d5d77f90ff45489d246bd447c3e9f28e98891e206dc17c79d4de1da6bd0f18e8` |
| `quic_default.bin` | 620 байт | `6e996949e69b2e99dba41b83660f43268527b8b4434f1ab33d61b4cfa1c89d1b` |

- На два 1200-байтовых образца также распространяется указанное выше
  уведомление Necronicle. Для `default_blob` отдельные условия в источнике
  не указаны.

## Библиотека и парсер стратегий Geneva

- Источник: [`avatarDD/geneva_c`](https://github.com/avatarDD/geneva_c),
  ревизия `bdb767d97e3af0f74de7db4d391bd38808e416cf`, файлы
  `src/library_data.h`, `src/strategy.c`, `src/pkt_fields.c`,
  `src/library.c`, `tests/geneva_strategies.h`.
- [BSD 3-Clause](docs/licenses/geneva-c.txt), Copyright (c) 2020, University of Maryland
  College Park (Geneva), Copyright (c) 2026, geneva_c contributors (C port).
  Библиотека стратегий сгенерирована в geneva_c из Geneva
  `library.py`; уведомление и условия BSD-3-Clause применяются к данным.
- В Rust перенесены 58 строк стратегий для тестов
  (`crates/r2o-controller/src/geneva_library.rs`) и поведение разбора
  и канонической печати (`crates/r2o-controller/src/geneva.rs`).
  Исходники C в Rust-крейт не включены.
- Эталонные строки `crates/r2o-controller/src/geneva_corpus.rs` получены
  прогоном geneva_c (`strategy_parse` + `strategy_print`) на 145 записях
  корпуса и 58 записях библиотеки на ПК; они используются только в тестах.
- Примитив `tamper{TCP:dataofs:replace:N}` реализован в R2OP независимо
  по семантике Geneva `strategy.c`/`pkt_fields.c`; исходный C-код в
  Rust-крейт не копировался.
- Компилятор поддерживаемого подмножества
  (`crates/r2o-controller/src/geneva_compile.rs`) и поля
  `REC_POISON_TCP`/`place=after` реализованы независимо по семантике
  `strategy.c`/`mutate.c`; исходный C-код не копировался.
- Бинарные фикстуры `crates/r2o-controller/tests/fixtures/geneva/*.bin`
  получены прогоном `geneva apply` на `tests/golden/in.pcap` из ревизии
  `bdb767d` (команда и стратегия — в [описании фикстур](https://github.com/t0fox/r2o/blob/515f4712d900c96c999b422daed9a031da5397f6/crates/r2o-controller/tests/fixtures/geneva/README.md)) и
  используются только в дифференциальном тесте.

## Public Suffix List

- `r2o-controller` использует crate `psl` версии `2.1.241` (MIT) для расчёта
  registrable domain. Встроенные правила взяты из Mozilla Public Suffix List
  и распространяются под MPL 2.0: [источник списка](https://publicsuffix.org/list/),
  [текст MPL 2.0](docs/licenses/public-suffix-list.txt).
- Точная версия зависимости закреплена в `Cargo.lock`.

## Ресурсы веб-панели

- Файлы интерфейса в `crates/r2o-panel/assets/` скопированы из указанного
  checkout r2o и поставляются как встроенные ресурсы.
- `gsap.js` — неизменённый GSAP 3.15.0; уведомление GreenSock о бесплатной
  стандартной лицензии сохранено в заголовке файла:
  https://gsap.com/standard-license.
- `marked.js` — UMD-сборка [Marked 18.3.0](https://github.com/markedjs/marked/tree/v18.3.0)
  из npm-пакета `marked@18.3.0`. Используется для разбора Markdown описаний
  выпусков на токены; DOM создаёт собственный адаптер панели.
  Логика исходной сборки сохранена, полный [текст лицензии](docs/licenses/marked.txt)
  дополнительно включён в заголовок поставляемого JS-файла.
- Шрифты Manrope, Unbounded и IBM Plex Mono
  сопровождаются текстами лицензий OFL в `crates/r2o-panel/assets/fonts/`.
  Для Unbounded из вариативных шрифтов подготовлены статические начертания
  SemiBold (600) для текста и Bold (700) для трёх символов логотипа r2o.

## Библиотеки инструментов сборки

Архивы для роутеров содержат уведомления для стандартной библиотеки Rust
([Apache-2.0](docs/licenses/rust-std-apache.txt) или [MIT](docs/licenses/rust-std-mit.txt)),
[musl](docs/licenses/musl-copyright.txt) и [Zig](docs/licenses/zig-license.txt).
Версии инструментов и варианты компоновки для каждого ABI указаны в
`.github/workflows/ci.yml` и скриптах сборки.

## Платформенный firewall

| Донор и ревизия | Использованные функции | Лицензия |
| --- | --- | --- |
| [DFW](https://github.com/pitkley/dfw/tree/30d7edeb20c3c4ef2722b8df2d9620346becc48a) | `FirewallBackend::apply`, `Nftables::apply`, `Iptables::restore`. Раздельные типы правил, пакет `nft -f` и транзакция `iptables-restore` через stdin | [MIT](docs/licenses/dfw.txt) |
| [nlink](https://github.com/p13marc/nlink/tree/174b5458c2191fff2e729bef99156c064a87067c) | `dump_frame::classify`, `done_result`, `Backoff::delay` | [MIT](docs/licenses/nlink.txt) |
| [rust-iptables](https://github.com/yaa110/rust-iptables/tree/e0e1f5dcc02023dbd162940af1b2f5159677dbd7) | `IPTables::new`, выбор iptables/ip6tables и определение поддержки `-w` по версии | [MIT](docs/licenses/rust-iptables.txt) |
| [Tailscale linuxfw](https://github.com/tailscale/tailscale/tree/da6276d77025ee2bce288c4ccf07b35e14f253a7/util/linuxfw) | `CheckIPv6`, читающая часть `CheckIPRuleSupportsV6`, проверка таблицы по образцу `checkSupportsV6Filter` | [BSD-3-Clause](docs/licenses/tailscale.txt) |

Реализация использует действующие утилиты и итератор Netlink R2O. Из netavark
(`ba588de03fb8c72d2dade087e288de9d63f785fc`), routerforge
(`b27670d45314fb2793a60fa359abfe3b9f37fbd9`) и zapret-gui
(`582e518cddde85187bec0aac9b38dee94f9a4186`) изучены соответственно firewall drivers,
инвентаризация возможностей Keenetic и восстановление после NDMS flush.
В приложение не включён код этих трёх проектов.


## WARP

Для проектирования опционального модуля изучены [z2OW](https://github.com/t0fox/z2OW/blob/fb55d0a280a6276413da4c508b6cc8a60e09088b/LICENSE) и [warpscout](https://github.com/vernette/warpscout/blob/484fdf9a8e022a0a06fc451b8906057788cfa256/LICENSE) под лицензией MIT. Использованы идеи раздельной проверки рукопожатия и трафика, выбора адресов и включения маршрутов по состоянию туннеля. Исходный код и исполняемые файлы этих проектов в модуль не входят.

Модуль использует библиотеку [BoringTun](https://github.com/cloudflare/boringtun) под BSD-3-Clause и стек [smoltcp](https://github.com/smoltcp-rs/smoltcp) под 0BSD. Отдельный архив WARP содержит уведомления о лицензиях его Rust-зависимостей.


Игровые профили загружаются во время работы из [ru-gaming-blocklist](https://github.com/YOZH3G/ru-gaming-blocklist). Репозиторий публикуется на условиях [передачи в общественное достояние](https://github.com/YOZH3G/ru-gaming-blocklist/blob/d2630f5/LICENSE).

### Флаги стран

Локальный атлас `warp-flags.webp` собран из изображений 4:3 проекта
[flag-icons 7.6.0](https://github.com/lipis/flag-icons/tree/0d8909b00aa8418802a5abf2afa82356b129a7ef).
Исходные изображения с двухбуквенными кодами отсортированы по имени и
отрисованы по 16 столбцов в ячейках 32 × 24 пикселя.

```text
The MIT License (MIT)

Copyright (c) 2013 Panayiotis Lipiridis

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
