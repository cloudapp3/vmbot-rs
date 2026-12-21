# vmbot-rs

[English](./README.md) | [简体中文](./README.zh-CN.md) | [Русский](./docs/readme/README.ru.md) | [Español](./docs/readme/README.es.md) | [日本語](./docs/readme/README.ja.md)

直接基于 [`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs) 核心库构建的**免进群验证码、纯静态单二进制、内置 8 国语言自适应（中/英/俄/西/日/韩/葡/德）、自带 5 步交互式部署向导与 `ratatui` 运维面板**的 Rust 版 Telegram 群组反灰产 / 反广告机器人（Go 姊妹版：[`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot)，底层 Go SDK：[`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)）。

传统的进群算术题和图片验证码只会劝退正常群友，却拦不住“真人接码进群潜伏，随后发送**跨频道引用挂件（`external_reply`）、个人主页 `Bio` 与绑定频道引流、陌生频道马甲代发、外部快拍转发、先发正常话再编辑篡改**”的新型灰产水军。`vmbot-rs` 直接基于 Bot API 10.x 强类型协议字段做微秒级结构判定，群内静默秒删零刷屏，常驻内存不到 10 MB，并与 Go 版 `vmbot` 保持 100% 环境变量及 `state.json` 兼容。

## 核心能力

- **原生 8 国语言全球化支持（`en` · `zh` · `ru` · `es` · `ja` · `ko` · `pt` · `de`）**：
  - **Telegram 侧自适应多语言**：自动识别管理员客户端 `language_code` 返回对应语种回复，同时支持分群独立固定语言（`/lang <en|zh|ru|es|ja|ko|pt|de|auto>`），单实例开启 `PUBLIC_MODE=true` 即可同时托管全球多语种社群；内置反混淆词库已覆盖中、英、俄、西、日、韩、葡、德高频主页引流词。
  - **向导与面板实时切语言**：自动匹配系统 `LANG` / `DEFAULT_LANG`（或 `--lang <code>`），向导开场支持一键选语言；在 `vmbot-rs tui` 面板中按 **`l`** 键即可在 8 种语言间实时无感切换。
- **内置 5 步交互式部署向导（`vmbot-rs init`）+ `ratatui` 实时管理面板（`vmbot-rs tui`）**：
  - 首次在终端直接运行 `./vmbot-rs`（未配置 Token 时自动拉起向导）或执行 `./vmbot-rs init`，无需手写 `.env` 或手查数字 ID：
    1. 粘贴 `BOT_TOKEN` 自动调 `getMe` 验活，并**自动检测 `@BotFather` 群组隐私模式开关**（`can_read_all_group_messages`）；
    2. 手机点击一次 `/start` 链接即可**自动捕获管理员账号与私聊审计会话 ID**；
    3. 方向键一键选防护预设（新群灰度观察 `delete` / 标准自动封禁 `ban` / 多群公益托管 `PUBLIC_MODE=true`）；
    4. 选择免域名长轮询或 HTTPS Webhook（自动生成 32 字节随机 `WEBHOOK_SECRET`，一键输出 `elite cf_gateway` / `Caddy` / `Nginx` 反代配置并自检公网 `/healthz`）；
    5. **一键创建 `vmbot` 低权限用户、写入 `/etc/vmbot/vmbot.env` 并安装启动加固版 `systemd` 服务**。
  - 日常随时执行 `vmbot-rs tui` 打开全屏 `ratatui` 监控与控制面板：按 `m` 零停机热切换单群处置档位（`SIGHUP` 热重载），按 `g` 切换全局默认档位，按 `l` 切换界面语言，按 `r` / `s` 一键重启或启停服务。
- **零验证码信任阶梯与五类灰产结构化拦截**：
  - 群主、管理员与本群绑定的官方通知频道（`linked_chat_id`）自动豁免（群元数据拉取异常时保守跳过防误删）；普通群友正常发言满 `5` 条自动晋升白名单。
  - 秒杀**静默进群挂牌广告号**（同时监听 `new_chat_members` 与 `chat_member`、繁简异体字折叠、动态口语收益诈骗模板、跑分收码黑话及诱导词+`@handle` 主页与群消息正文双重导流核验，不误伤正常开发者 Bio 与群内 `@管理员` 提问）、`getStickerSet` 引流贴纸包标题透视（专杀“点此贴纸了解”）、新人聊满 2 条文字解锁发图/贴纸/视频门槛（`MEDIA_UNLOCK_MESSAGES=2`，零 OCR 内存开销）、新人原生联系人名片（`contact`）与第三方内联按钮卡（`via_bot`）、地图定位/投票等非文本藏词卡片、贴纸刷白名单防刷保护、跨频道外部引用（`external_reply`）、新人主页 `Bio` 与个人推广频道（`personal_chat`）、陌生频道马甲（`banChatSenderChat`）与外部快拍（`story`）、单趟零宽/全角混淆链接、`edited_message` 篡改及 CAS 云端黑名单。
- **群内静默秒删 + 累计 3 次循环禁言一周 + 私聊一键误杀解封**：在温和的 `delete` 档位下，同一用户累计被删满 `3` 次自动触发 `7d`（一周）禁言并重置计数周期，解禁后若再满 `3` 次继续自动禁言一周（`STRIKE_MUTE_THRESHOLD=3`、`STRIKE_MUTE_DURATION=7d`）；群内零刷屏提示，私聊审计卡点击恢复时实时校验操作人 `can_restrict_members` 权限。

## 30 秒交互式上手

```bash
git clone https://github.com/cloudapp3/vmbot-rs.git
cd vmbot-rs
cargo build --release

# 运行 8 国语言 5 步向导，一键完成 Token 校验、手机 /start 配对并安装启动 systemd 服务：
sudo ./target/release/vmbot-rs init

# 日常打开全屏实时运维面板（面板内按 l 键可实时切换 8 国语言）：
sudo vmbot-rs tui
```

## 常用命令速查

### 终端 CLI 子命令
- `vmbot-rs init [--lang <en|zh|ru|es|ja|ko|pt|de>]` — 启动 5 步流式部署与 `systemd` 一键安装向导。
- `vmbot-rs tui [--lang <CODE>]` — 打开 `ratatui` 全屏实时运维与群组策略管理面板。
- `vmbot-rs status` — 输出非交互式服务健康度与累计拦截统计摘要。
- `vmbot-rs run` — 直接以前台守护进程方式运行（供 `systemd` / Docker 调用）。

### Telegram 群管指令
- `/settings` — 打开群组独立策略与动态黑白词库私聊控制台（支持**严格交易群 / 技术交流群 / 宽松吹水群**一键预设、**自动删除入群/退群系统提示开关**、分群信任门槛/媒体锁/三振禁言及自定义违禁词、放行域名、黑贴纸包管理）。
- `/spam [自定义违禁词]` — 群管理员**回复**漏网广告消息发送 `/spam`，立即群内静默双删 + 永久封禁踢出，并向私聊推送高危特征（贴纸包、导流 `@handle`、推广域名）一键拉黑反哺卡（支持误封一键解封回滚与全局跨群同步）。
- `/status` — 查看当前群组的信任阈值、处置档位、检测开关与当前语言。
- `/stats` — 查看累计静默拦截条数、命中规则分布与已晋升白名单人数。
- `/trust` — 在群内回复某人发送 `/trust`（或私聊 `/trust <群ID> <用户ID>`），立即将其加入信任白名单。
- `/bindlog <群ID> [off]` — 在私聊或管理小群将 `<群ID>` 的拦截审计卡绑定到当前会话（加 `off` 恢复纯静默）。
- `/mode <ban|mute|delete>` — 单独设置当前群（或私聊 `/mode <群ID> <档位>`）的违规处置动作。
- `/lang <en|zh|ru|es|ja|ko|pt|de|auto>` — 单独设置目标群的交互与审计卡语言（`auto` 恢复跟随管理员客户端语言）。

## 极简自建部署

`vmbot-rs` 采用纯 `rustls` 构建（零 OpenSSL、零外部数据库依赖），单二进制约 7 MB，一台年付 \$10 左右的 1C1G 轻量 VPS 即可稳定托管上千个群组。挑选便宜高性价比自建服务器可参考 **[VPSHub 实时库存与实测跑分广场](https://vpshub.bestcheapvps.org)**。

## 技术底座

- **[`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs)** — 强类型 Rust Telegram Bot API 10.3+ SDK。
- **[`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)** & **[`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot)** — 同源协议流水线的 Go 版 SDK 与 Go 版 `vmbot`，共享一致的配置项与状态文件结构。

## 开源协议

MIT
