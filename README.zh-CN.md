# vmbot-rs

[English](./README.md) | [简体中文](./README.zh-CN.md)

基于 [`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs) 与 `tgbot-ext` 构建的**免进群验证码、单二进制、原生支持多租户公益托管**的 Rust 版 Telegram 群组反灰产 / 反广告机器人（Go 姊妹版：[`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot)，底层 Go SDK：[`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)）。

传统的进群算术题和图片验证码只会劝退正常群友，却拦不住“真人接码进群潜伏，随后发送**跨频道引用挂件（`external_reply`）、个人主页 `Bio` 与绑定频道引流、陌生频道马甲代发、外部快拍转发、先发正常话再编辑篡改**”的新型灰产水军。`vmbot-rs` 直接基于 Bot API 10.x 强类型协议字段做微秒级结构判定，群内静默秒删零刷屏，常驻内存不到 10 MB，并可读取 Go 版 `vmbot` 的 `state.json`。

## 核心能力

- **零验证码信任阶梯**：不弹任何进群验证。群主、管理员与本群绑定的官方通知频道自动豁免；普通群友正常发言满 `5` 条（`TRUST_THRESHOLD` 可调）自动晋升白名单，后续发言直通不打扰。
- **针对 2026 五类常见灰产绕过手法**：
  - **跨频道外部引用秒杀（`external_reply`）**：正文只发“👍/同意”但挂载外部黄赌毒/引流频道引用块，直接识别秒删；自动放行本群自身绑定频道的通知引用（群元数据拉取异常时保守跳过，绝不误删官方通知）。
  - **新人主页 `Bio` 与个人频道（`personal_chat`）核验**：对未转正新人通过带 TTL 缓存的 `getChat` 检查简介引流词、邀请链接及挂载的推广频道。
  - **陌生频道马甲（`sender_chat`）与外部快拍（`story`）拦截**：自动删除并封禁未经授权的频道代发身份（`banChatSenderChat`）及外部快拍名片转发。
  - **单趟零宽/全角清洗与 `edited_message` 复检**：无正则回溯风险的单趟字符扫描，剥离零宽字符、全角英文（`Ｔ.ｍｅ`）与拆字标点（`看·我·简·介`），拦截伪装超链接（`text_link`），并实时复检编辑后的消息。
  - **CAS 云端黑名单联防**：内置带缓存的 Combot Anti-Spam 异步查询，网络波动自动放行不卡群。
- **群内静默秒删 + 私聊一键误杀解封**：不在群内发任何“已封禁某某”提示；拦截详情与原文快照私聊推送至审计会话，点击 **`✅ 误杀解封并加白`** 时实时复核操作人管理员权限（`can_restrict_members`），按原处置精确执行解封或解除禁言并加白。
- **原生多租户公益托管模式（`PUBLIC_MODE=true`）**：
  - 未绑定审计会话的外部群默认纯静默删封、硬盘零聊天原文留存，保护第三方群隐私；外部群主可私聊发送 `/bindlog <群ID>` 将自己群的审计卡独立绑定到本人私聊或管理小群；
  - 监听 `my_chat_member` 事件：被拉进新群若缺删除消息权限，仅发送 1 条简短权限提示；被移出群自动清理状态；
  - 内置单群 L1 查询速率桶（防止单个万人群遭遇炸群时挤占全局 Bot API 配额）与 5 秒消抖合并原子落盘。

## 30 秒快速上手

1. 在 `@BotFather` 创建机器人，发送 `/setprivacy` 选择 `Disable`（关闭隐私模式以便接收群内普通消息）。
2. 将机器人拉入群组设为管理员，勾选 **删除消息** 与 **封禁用户** 权限。
3. 使用 Rust 1.88 或以上版本编译并运行：

```bash
git clone https://github.com/cloudapp3/vmbot-rs.git
cd vmbot-rs
cargo build --release

export BOT_TOKEN="123456789:你的机器人TOKEN"
export AUDIT_CHAT_ID="你的个人Telegram数字ID或审计群ID"
./target/release/vmbot-rs
```

若要作为对外免费公益机器人托管多群，只需额外设置 `PUBLIC_MODE=true`（建议配合 `WEBHOOK_ADDR` 与 Caddy / Cloudflare 开启 `AckAfterEnqueue` Webhook 模式）。

## 极简部署

`vmbot-rs` 采用纯 `rustls` 构建（零 OpenSSL、零外部数据库依赖），单二进制仅数 MB，一台年付 \$10 左右的 1C1G 轻量 VPS 即可稳定托管上千个群组。挑选便宜高性价比自建服务器可参考 **[VPSHub 实时库存与实测跑分广场](https://vpshub.bestcheapvps.org)**。

systemd 单元的 `StateDirectory=vmbot` 默认将状态写到 `/var/lib/vmbot/state.json`。Go 和 Rust 实例同时运行时应使用独立状态文件。Go 版读取共同字段，写回时会丢弃 Rust 特有的 `chat_policies`。参见 [deploy/vmbot-rs.service](./deploy/vmbot-rs.service)。容器使用 musl 静态构建，参见 [Dockerfile](./Dockerfile)。

## 管理指令

- `/status` — 查看当前群组的信任阈值、处置档位与检测模块状态。
- `/stats` — 查看累计静默拦截条数、命中规则分布与已晋升白名单人数。
- `/trust` — 在群内回复某人发送 `/trust`（或私聊 `/trust <群ID> <用户ID>`），立即将其加入信任白名单。
- `/bindlog <群ID> [off]` — 在私聊或管理小群将 `<群ID>` 的拦截审计卡绑定到当前会话（加 `off` 恢复纯静默）。公益模式要求调用人在目标群实时具备封禁或限制成员的权限。
- `/mode <ban|mute|delete>` — 单独设置当前群（或私聊 `/mode <群ID> <档位>`）的违规处置动作。

## 技术底座

- **[`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs)** — 强类型 Rust Telegram Bot API 10.3+ SDK 与 `tgbot-ext` 应用调度层（提供优先级路由分组、有界并发背压队列、幂等重试传输层与零端口 `MockTransport`）。
- **[`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)** & **[`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot)** — 同源协议流水线的 Go 版 SDK 与 Go 版 `vmbot`，沿用相同的配置约定和状态文件基础字段。

## 开源协议

MIT
