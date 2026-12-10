# vmbot-rs

[English](../../README.md) | [简体中文](../../README.zh-CN.md) | [Русский](./README.ru.md) | [Español](./README.es.md) | [日本語](./README.ja.md)

Антиспам-бот на Rust без капчи в одном бинарном файле для групп Telegram, построенный на базе [`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs) (Go-версия: [`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot) на [`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)).

## Возможности

- **8 встроенных языков (`en`, `zh`, `ru`, `es`, `ja`, `ko`, `pt`, `de`)**: автоматическое определение `language_code` администратора в Telegram, команда `/lang <код|auto>`, а также переключение языка интерфейса в реальном времени клавишей `l` в `vmbot-rs tui`.
- **5-шаговый мастер установки (`vmbot-rs init`) + панель `ratatui` (`vmbot-rs tui`)**: проверка `BOT_TOKEN` и `Group Privacy` в `@BotFather`, привязка администратора в 1 клик через `/start`, генерация конфигов для `elite cf_gateway` / `Caddy` / `Nginx` и автоматическая установка службы `systemd`.
- **Защита без капчи**: мгновенная блокировка внешних цитат (`external_reply`), спама в био и личных каналах (`personal_chat`), чужих каналов (`sender_chat`), сторис и базы CAS (`api.cas.chat`) с тихим удалением в группе и карточками разблокировки в ЛС.

## Быстрый старт

```bash
git clone https://github.com/cloudapp3/vmbot-rs.git
cd vmbot-rs
cargo build --release

sudo ./target/release/vmbot-rs init --lang ru
sudo vmbot-rs tui
```

Для недорогого VPS ($10/год, < 10 МБ RAM) смотрите рейтинги и наличие серверов на **[VPSHub](https://vpshub.bestcheapvps.org)**. Лицензия: MIT.
