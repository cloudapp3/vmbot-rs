# vmbot-rs

[English](./README.md) | [简体中文](./README.zh-CN.md) | [Русский](./docs/readme/README.ru.md) | [Español](./docs/readme/README.es.md) | [日本語](./docs/readme/README.ja.md)

Zero-captcha, single-binary Rust Telegram group anti-ad & anti-spam bot with **8-language internationalization (`en`, `zh`, `ru`, `es`, `ja`, `ko`, `pt`, `de`)**, a **built-in 5-step interactive setup wizard (`vmbot-rs init`)**, and a **full-screen `ratatui` operations dashboard (`vmbot-rs tui`)**, built directly on [`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs) (Go sibling: [`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot) on [`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)).

Join-time math or button captchas annoy real members and fail against human-farmed accounts that solve the prompt once, lurk quietly, and later drop **cross-channel `external_reply` quote cards, profile `bio` + `personal_chat` funnels, spoofed `sender_chat` channel personas, external `story` forwards, or delayed message edits**. `vmbot-rs` inspects Bot API 10.x structural fields directly in under a millisecond, deletes spam silently without cluttering group chat, and idles under 10 MB RAM — ready for both private self-hosting and multi-tenant global public hosting (`PUBLIC_MODE=true`).

## Highlights

- **Native 8-Language Support (`en` · `zh` · `ru` · `es` · `ja` · `ko` · `pt` · `de`)**:
  - **Telegram adaptive i18n**: Automatically replies in each admin's Telegram client `language_code`, supports per-group language overrides via `/lang <en|zh|ru|es|ja|ko|pt|de|auto>`, and includes multilingual obfuscated profile-funnel keyword detection alongside language-agnostic Bot API structural checks.
  - **Localized CLI Wizard & Live TUI Switch**: Auto-detects system `LANG` / `DEFAULT_LANG` (or `--lang <code>`), offers a language selector on first launch, and lets you press **`[l]`** inside `vmbot-rs tui` to switch all dashboard panels across 8 languages in real time.
- **Built-in 5-Step Setup Wizard (`init`) + Full-Screen `ratatui` Console (`tui`)**:
  - Run `./vmbot-rs` in an unconfigured terminal (or `sudo ./vmbot-rs init`) for zero-manual-config onboarding:
    1. Masked `BOT_TOKEN` entry with live `getMe` verification and **automatic `@BotFather` Group Privacy (`can_read_all_group_messages`) check**;
    2. **1-tap phone `/start` pairing** capturing your admin ID and private audit chat automatically;
    3. Arrow-key protection presets (`delete` safe observation / `ban` standard enforcement / `PUBLIC_MODE=true` multi-tenant public hosting);
    4. Zero-port Long Polling or HTTPS Webhook setup (auto-generates a 32-byte random `WEBHOOK_SECRET`, outputs ready-to-copy `elite cf_gateway` / `Caddy` / `Nginx` configs, and probes public `/healthz`);
    5. **1-click `systemd` service installer** creating the unprivileged `vmbot` user, `/etc/vmbot/vmbot.env`, and hardened `vmbot-rs.service`.
  - Run `vmbot-rs tui` anytime for a live full-screen `ratatui` dashboard with 1-key per-group mode hot-reloading (`[m]` via `SIGHUP`), global mode cycling (`[g]`), live language switching (`[l]`), and service restart (`[r]`).
- **Zero-Captcha Trust Ladder & 2026 Grey-Industry Defense**:
  - Exempts group admins and the group's own linked broadcast channel (`linked_chat_id`, failing open safely on transient `getChat` errors); promotes members after `5` clean messages (`TRUST_THRESHOLD`).
  - Silent join-time anti-billboard inspection (`new_chat_members` + `chat_member`, Traditional-to-Simplified CJK folding, dynamic profit-scam templates including unitless/spoken CJK amounts, and CTA + `@handle` Bio & message-body funnel detection without false-positiving developer bios or normal `@admin` replies), `getStickerSet` sticker-pack title funnel inspection (`STICKER_CHECK_ENABLED`), 2-message newcomer rich-media unlock gate (`MEDIA_UNLOCK_MESSAGES=2`), native `Contact` / `via_bot` inline button ad cards & `Venue`/`Poll` non-text payloads, anti-sticker trust-farming guard, cross-channel `external_reply` quote cards, newcomer `bio` / `personal_chat` funnels, unapproved `sender_chat` channel personas (`banChatSenderChat`), external `story` forwards, zero-width / full-width obfuscated links, `edited_message` swaps, and CAS (`api.cas.chat`) blacklisted accounts.
- **Silent Group Deletion + 1-Click Private Audit Recovery**: In `delete` observation mode, automatically escalates every `3` message deletions against the same user into a `7d` (1-week) temporary mute on a repeating 3-strike cycle (`STRIKE_MUTE_THRESHOLD=3`, `STRIKE_MUTE_DURATION=7d`). Zero "user X was banned" clutter in group chat; private audit cards verify live `can_restrict_members` admin rights before reversing ban/mute and whitelisting.

## 30-Second Guided Setup

```bash
git clone https://github.com/cloudapp3/vmbot-rs.git
cd vmbot-rs
cargo build --release

# Launch the 8-language 5-step wizard & 1-click systemd installer:
sudo ./target/release/vmbot-rs init

# Open the full-screen ratatui management console anytime (press `l` to switch language):
sudo vmbot-rs tui
```

## CLI & Telegram Commands

### CLI Subcommands
- `vmbot-rs init [--lang <en|zh|ru|es|ja|ko|pt|de>]` — Launch the 5-step interactive setup wizard & 1-click `systemd` installer.
- `vmbot-rs tui [--lang <CODE>]` — Open the full-screen `ratatui` operations & policy management console.
- `vmbot-rs status` — Print a non-interactive service & interception summary.
- `vmbot-rs run` — Run the bot daemon directly in foreground (used by `systemd` and Docker).

### Telegram Admin Commands
- `/settings` — Open the interactive per-group policy & custom rules console in private chat (1-click **Strict Trade / Tech Group / Chill Chat** presets, **auto-delete join/leave service notices toggle**, per-group trust/media/strike thresholds, and custom blocked keywords, allowed domains, blacklisted sticker packs & `@handles`).
- `/spam [keyword]` — Reply to an offending message in group with `/spam` to silently delete both messages, permanently ban (`revoke_messages`), and receive a 1-click DM feature-extraction card (with 1-tap global cross-group sync & undo rollback).
- `/status` — Show active trust threshold, punishment mode, detector switches, and language.
- `/stats` — Show cumulative silent interceptions, per-rule breakdown, and promoted member count.
- `/trust` — Reply to a member in group with `/trust` (or `/trust <group_id> <user_id>` in DM) to whitelist immediately.
- `/bindlog <group_id> [off]` — Bind (or unbind) the current private chat / admin log group to receive audit recovery cards for `<group_id>`.
- `/mode <ban|mute|delete>` — Override the enforcement mode for a specific group.
- `/lang <en|zh|ru|es|ja|ko|pt|de|auto>` — Set per-group interaction & audit-card language (or `auto` to follow admin Telegram locale).

## Lightweight Self-Hosting

`vmbot-rs` compiles to a single static Rust binary (`rustls`, zero OpenSSL or database dependencies) and comfortably hosts hundreds of active groups on a \$10/yr 1-vCPU VPS. Need a cheap, verified low-latency VPS? Check live stock and benchmark rankings on **[VPSHub](https://vpshub.bestcheapvps.org)**.

## Ecosystem

- **[`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs)** — Strongly typed Rust Telegram Bot API 10.3+ SDK powering `vmbot-rs`.
- **[`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)** & **[`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot)** — Sibling zero-dependency Go SDK and Go edition of `vmbot` sharing an identical configuration and `state.json` format.

## License

MIT
