# vmbot-rs

[English](./README.md) | [简体中文](./README.zh-CN.md)

Zero-captcha, single-binary Rust Telegram group anti-ad & anti-spam bot built on [`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs) and `tgbot-ext` (Go sibling: [`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot) on [`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)).

Join-time math or button captchas annoy real members and fail against modern human-farmed accounts that solve the prompt once, lurk quietly, and later drop **cross-channel `external_reply` quote cards, profile `bio` + `personal_chat` funnels, spoofed `sender_chat` channel personas, external `story` forwards, or delayed message edits**. `vmbot-rs` inspects Bot API 10.x structural fields directly in under a millisecond, deletes spam silently without cluttering group chat, and idles under 10 MB RAM — ready for both private self-hosting and multi-tenant public-utility hosting (`PUBLIC_MODE=true`).

## Highlights

- **Zero-Captcha Trust Ladder**: No join prompts. Group admins and the group's own linked broadcast channel (`linked_chat_id`) are exempted automatically; regular members promote to the permanent whitelist after `5` clean messages (`TRUST_THRESHOLD`), bypassing checks thereafter.
- **Built for 2026 Grey-Industry Bypass Vectors**:
  - **Cross-channel `external_reply` widgets**: Catches "+1 / agree" messages carrying attached quote blocks from external spam channels while exempting the group's own linked channel (and failing open safely if group metadata is temporarily unreachable).
  - **Newcomer `GetChat` `bio` & `personal_chat` inspection**: Cached `getChat` inspection flags untrusted accounts whose bio or mounted personal channel promotes gambling, adult funnels, or invite links.
  - **Unapproved `sender_chat` & external `story` forwards**: Automatically deletes and bans unauthorized channel personas (`banChatSenderChat`) and external story cards.
  - **Single-pass Unicode de-obfuscation & `edited_message` re-check**: Strips zero-width format characters, folds full-width ASCII (`Ｔ.ｍｅ`), collapses separator-split keywords (`看·我·简·介`), blocks disguised `text_link` URLs, and re-evaluates edited messages.
  - **CAS cloud blacklist**: Built-in cached Combot Anti-Spam (`api.cas.chat`) lookup that fails open on upstream timeouts so group chat never stalls.
- **Silent Group Deletion + 1-Click Private Audit Recovery**: Zero "user X was banned" spam inside your group. Interception cards go privately to your DM or admin log group with **`✅ 误杀解封并加白`** (verifying live `can_restrict_members` privileges before reversing ban/mute and whitelisting).
- **Multi-Tenant Public Hosting Ready (`PUBLIC_MODE=true`)**: Per-group `/bindlog` audit routing (zero message forwarding for unbound third-party groups), `/mode` per-group punishment overrides, `my_chat_member` onboarding permission self-checks, per-chat L1 burst rate limiting, and 5-second debounced crash-safe JSON snapshots (imports Go `vmbot`'s `state.json`).

## Quick Start

1. Create a bot via `@BotFather` and run `/setprivacy` -> `Disable` so the bot receives normal group messages.
2. Add the bot to your group as an administrator with **Delete Messages** and **Ban Users** permissions.
3. Build with Rust 1.88 or newer and run:

```bash
git clone https://github.com/cloudapp3/vmbot-rs.git
cd vmbot-rs
cargo build --release

export BOT_TOKEN="123456789:YOUR_BOT_TOKEN"
export AUDIT_CHAT_ID="YOUR_TELEGRAM_USER_ID"
./target/release/vmbot-rs
```

## Lightweight Self-Hosting

`vmbot-rs` builds as a single executable with `rustls` and no OpenSSL or database dependency. The included Docker build uses musl for a static binary. Need a cheap, verified low-latency VPS? Check live stock and benchmark rankings on **[VPSHub](https://vpshub.bestcheapvps.org)**.

The systemd unit uses `StateDirectory=vmbot` and defaults to `/var/lib/vmbot/state.json`. Keep separate state files for concurrently running Rust and Go instances. The Go edition reads shared fields but discards Rust-only `chat_policies` when saving. See [deploy/vmbot-rs.service](./deploy/vmbot-rs.service).

## Admin Commands

- `/status` — Show active trust threshold, punishment mode, and detector switches for the current group.
- `/stats` — Show cumulative silent interceptions, per-rule breakdown, and promoted member count.
- `/trust` — Reply to a member in group with `/trust` (or `/trust <group_id> <user_id>` in DM) to whitelist immediately.
- `/bindlog <group_id> [off]` — Bind (or unbind) the current private chat / admin log group to receive audit recovery cards for `<group_id>`. In public mode this requires live restriction rights in that group.
- `/mode <ban|mute|delete>` — Override the enforcement mode for a specific group.

## Ecosystem

- **[`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs)** — Strongly typed Rust Telegram Bot API 10.3+ SDK & `tgbot-ext` application layer powering `vmbot-rs`.
- **[`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)** & **[`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot)** — Sibling zero-dependency Go SDK and Go edition of `vmbot` sharing configuration conventions and the core `state.json` fields.

## License

MIT
