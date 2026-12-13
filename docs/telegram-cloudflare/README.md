# Свой Cloudflare Worker для Telegram в R2O

Пошаговое развёртывание собственного Worker из браузера, без VPS, покупки домена
и SSH на роутере. Понадобятся аккаунт Cloudflare, доступ к его панели управления
и установленный R2O.

**[Открыть готовый worker.js](worker.js)** — скрипт с ограничением адресов
назначения, тайм-аутами и ограниченной очередью записи в TCP.

Основной маршрут использует TCP 443. Если Telegram указывает для соединения
порт 5222, заполните список адресов в шаге 6.

## 1. Войдите в Cloudflare

Откройте [dash.cloudflare.com/sign-up](https://dash.cloudflare.com/sign-up).
Создайте бесплатный аккаунт и подтвердите почту либо войдите в существующий.

В панели Cloudflare откройте **Compute → Workers & Pages**. В зависимости от
версии интерфейса раздел может находиться в другой группе меню.

<img src="https://github.com/user-attachments/assets/d81e3522-045a-4e65-9c2e-5545b7ad409a" width="250" alt="Раздел Workers & Pages в меню Cloudflare">

## 2. Создайте Worker

Нажмите **Create application** (в некоторых версиях интерфейса — **Create**).

<img src="https://github.com/user-attachments/assets/7ac65944-8761-42a6-ab6d-ba5f9080c883" width="900" alt="Кнопка Create application">

Выберите **Start with Hello World!**. Если интерфейс предлагает **Create Worker**,
выберите создание обычного Worker, а не сайта Pages.

<img src="https://github.com/user-attachments/assets/ff901439-c2a1-4867-95de-e11b82a37044" width="586" alt="Выбор шаблона Start with Hello World">

Введите имя, например `telegram-r2o`, и нажмите **Deploy**.

<img src="https://github.com/user-attachments/assets/bb68d49a-166d-42a0-8fe2-bd2b16c0d066" width="500" alt="Выбор имени и первый Deploy">

Если Cloudflare предлагает зарегистрировать бесплатный поддомен
`workers.dev`, задайте его и продолжите. Покупать отдельный домен не нужно.

## 3. Вставьте готовый скрипт

На странице созданного Worker нажмите **Edit code**.

<img src="https://github.com/user-attachments/assets/6bcdf839-d776-47e9-9d18-ba0efdf53244" width="850" alt="Кнопка Edit code в Cloudflare">

1. Откройте [worker.js](worker.js) в этом репозитории и нажмите **Raw**.
2. Скопируйте весь файл (Ctrl+A, Ctrl+C).
3. В редакторе Cloudflare выберите файл с кодом шаблона, например `worker.js`.
4. Выделите весь старый код (Ctrl+A) и вставьте скопированный (Ctrl+V).

<img src="https://github.com/user-attachments/assets/daf131ed-82d5-40f0-a7eb-daeb598bea40" width="900" alt="Онлайн-редактор кода Worker">

На скриншоте показан редактор из исходного руководства Flowseal.
Используйте именно файл [worker.js](worker.js) из R2O, а не текст со скриншота.

Нажмите **Deploy** ещё раз, чтобы опубликовать новый код.

<img src="https://github.com/user-attachments/assets/58d8f83e-d8b5-40cf-a30f-741d7311047b" width="415" alt="Кнопка Deploy для публикации кода">

Дождитесь успешного развёртывания. Для обычного TCP 443 дополнительные переменные,
платные сервисы и сторонние библиотеки не нужны.

## 4. Скопируйте адрес Worker

На странице Worker найдите его активный адрес `workers.dev`.
При необходимости проверьте **Settings → Domains & Routes** и включите
домен `workers.dev`.

<img src="https://github.com/user-attachments/assets/4fb0b111-8026-4d17-b993-6c70ec37f1f5" width="414" alt="Адрес опубликованного Worker">

Пример адреса:

```text
https://telegram-r2o.example.workers.dev
```

Откройте свой адрес в обычной вкладке браузера. Ответ **HTTP 426** с текстом
`Expected WebSocket` означает, что опубликованный скрипт отвечает на обычный
HTTP-запрос. Это ещё не доказательство работы маршрута до Telegram.

## 5. Добавьте Worker в R2O

Откройте веб-панель R2O по LAN-адресу роутера, например
[http://192.168.1.1:8090](http://192.168.1.1:8090).

1. В разделе **Telegram** нажмите **Настроить** в строке **CF Workers**. Откроется окно **Мои Workers**.
2. В поле **Домен Worker** вставьте только hostname своего Worker:

   ```text
   telegram-r2o.example.workers.dev
   ```

   Без `https://`, порта, слеша и пути `/apiws`.
3. Нажмите **Добавить домен**, затем **Сохранить**.
4. Если локальный Telegram-прокси выключен, включите его в панели.

Можно добавить до восьми доменов. Существующие рабочие домены удалять не нужно.
При сохранении настройки Telegram применяются штатным способом.

## 6. Настройте TCP 5222 при необходимости

1. В окне **Мои Workers** нажмите **Скопировать IP для TCP 5222**. Панель берёт точные IPv4 и IPv6 из записей карты Telegram с портом 5222. Если браузер выделил строку для ручного копирования, нажмите Ctrl+C или ⌘+C.
2. В Cloudflare откройте свой Worker → **Settings → Variables and Secrets → Add**. Выберите тип **Text**, в поле имени введите `D2O_TG_5222_TARGETS`, а в поле значения вставьте скопированную строку. [Настройка переменных в Cloudflare](https://developers.cloudflare.com/workers/configuration/environment-variables/#add-environment-variables-via-the-dashboard)
3. Нажмите **Deploy**. Когда список адресов изменится, скопируйте новую строку из R2O и обновите значение в Cloudflare.

Если список пуст или карта устарела, оставьте переменную незаполненной. Основной маршрут на 443 работает с настройками по умолчанию для сетей Telegram.

## 7. Проверьте подключение

В разделе **Telegram** нажмите **Проверить DC1–DC5**. Найдите результат для домена своего Worker и проверьте, получен ли ответ MTProto. Статус HTTP 101 показывает только переход на WebSocket.

Переподключите Telegram, отправьте сообщение и дождитесь полной загрузки фото или видео. Если нужно проверить исходящий порт Worker, временно добавьте в Cloudflare текстовую переменную `D2O_TG_LOG_SESSIONS` со значением `1` и нажмите **Deploy**. После завершения соединения найдите в журнале Worker событие `d2o_tg_session_end` с полем `port`, равным `5222`. Поле `bytes_to_ws` показывает объём данных, переданных обратно клиенту.

### Как найти одну и ту же сессию в R2O и Cloudflare

Откройте **Telegram → Завершённые сессии** и нажмите **Обновить**. Для каждого соединения видны маршрут, DC, объём данных в обе стороны и причина завершения. Номер Worker соответствует его позиции в списке на момент соединения. Прокси хранит в памяти до 24 завершённых отслеживаемых сессий. После его перезапуска история очищается.

При сбое сразу скачайте JSON диагностики, пока прокси работает и запись диагностики не приостановлена. В поле `telegram_sessions` найдите сессию с `route = cloudflare_worker`. Сравните её `cf_ray` с `$metadata.rayId` в событии Worker или с первыми 16 символами `ray` в `d2o_tg_session_end`. Если заголовок CF-Ray не пришёл, точной связи по этому признаку нет.

Для сверки на компьютере из каталога R2O выполните команду, подставив свои имена файлов. Можно передать несколько выгрузок Cloudflare в виде JSON-массивов.

```sh
python3 scripts/telegram-worker-report.py r2o-diagnostics.json worker.json
```

В `matches` будут только совпадения по CF-Ray. Скрипт не загружает файлы в сеть. При включённом журнале сессий сравните направление трафика, `ws_code`, `peer_ws_code` и `reason` с историей R2O. Счётчик Worker в сторону TCP может включать 64 байта начального рукопожатия, которые R2O не считает полезной нагрузкой. Статусы `canceled` и `responseStreamDisconnected` сами по себе не указывают, кто оборвал соединение.

## Если что-то не работает

| Симптом | Что проверить |
| --- | --- |
| В браузере HTTP 426 / Expected WebSocket | Нормальный ответ опубликованного кода на запрос без WebSocket. |
| Hello World | Опубликован исходный шаблон; замените его на worker.js и снова нажмите Deploy. |
| HTTP 403 | Для TCP 5222 сверьте адрес с текущим списком в **Мои Workers** и значением переменной в Cloudflare. |
| HTTP 501 / Telegram 5222 is disabled | Проверьте имя и значение переменной `D2O_TG_5222_TARGETS` и нажмите **Deploy**. |
| HTTP 502 или 504 | Worker не смог открыть TCP-соединение до Telegram либо истёк тайм-аут. |
| Домен не сохраняется | Укажите только hostname и убедитесь, что домен ещё не добавлен. |
| Telegram работает, но маршрут Worker не подтверждён | Проверьте результаты DC и фактический использованный маршрут. |

Список допустимых сетей Telegram ограничивает назначения, но не служит
аутентификацией клиента. Не публикуйте свой hostname без необходимости.
Следите за расходом ресурсов в панели Cloudflare. На бесплатном тарифе
действуют [лимиты Workers](https://developers.cloudflare.com/workers/platform/limits/),
в том числе 100 000 запросов в сутки; условия тарифа могут измениться.

## Источники и лицензии

- В исходнике Worker сохранён полный MIT-текст Flowseal. Техническое
  происхождение кода указано в [сведениях о лицензиях](../../THIRD_PARTY_NOTICES.md).
- Скриншоты интерфейса Cloudflare — из [руководства Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy/blob/main/docs/RU/CfWorker.md)
  ([MIT](https://github.com/Flowseal/tg-ws-proxy/blob/main/LICENSE),
  Copyright (c) 2026 Flowseal). Изображения подключены по оригинальным
  GitHub-ссылкам. Вид и расположение кнопок могут отличаться от текущего
  интерфейса Cloudflare.
- [Официальная инструкция Cloudflare](https://developers.cloudflare.com/learning-paths/workers/get-started/first-worker/)
  и [документация WebSocket API](https://developers.cloudflare.com/workers/runtime-apis/websockets/).
