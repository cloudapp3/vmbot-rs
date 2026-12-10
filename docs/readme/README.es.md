# vmbot-rs

[English](../../README.md) | [简体中文](../../README.zh-CN.md) | [Русский](./README.ru.md) | [Español](./README.es.md) | [日本語](./README.ja.md)

Bot antispam sin captcha en un solo binario Rust para grupos de Telegram, construido directamente sobre [`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs) (edición en Go: [`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot) sobre [`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)).

## Características Principales

- **Soporte nativo en 8 idiomas (`en`, `zh`, `ru`, `es`, `ja`, `ko`, `pt`, `de`)**: detección automática del idioma de Telegram del administrador, comando `/lang <código|auto>` por grupo y cambio instantáneo con la tecla `l` en `vmbot-rs tui`.
- **Asistente de 5 pasos (`vmbot-rs init`) + Consola `ratatui` (`vmbot-rs tui`)**: verificación de `Group Privacy` en `@BotFather`, vinculación de administrador con un toque en `/start`, plantillas de proxy inverso (`elite cf_gateway` / `Caddy` / `Nginx`) e instalación de `systemd` en un clic.
- **Protección silenciosa sin captcha**: bloquea citas externas (`external_reply`), spam en biografía/canal personal (`personal_chat`), canales no autorizados (`sender_chat`), historias externas y cuentas en la lista negra CAS (`api.cas.chat`), enviando tarjetas privadas de recuperación en un clic.

## Inicio Rápido

```bash
git clone https://github.com/cloudapp3/vmbot-rs.git
cd vmbot-rs
cargo build --release

sudo ./target/release/vmbot-rs init --lang es
sudo vmbot-rs tui
```

¿Buscas un VPS económico de ~\$10/año (< 10 MB RAM)? Consulta stock y benchmarks en **[VPSHub](https://vpshub.bestcheapvps.org)**. Licencia: MIT.
