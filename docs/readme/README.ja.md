# vmbot-rs

[English](../../README.md) | [简体中文](../../README.zh-CN.md) | [Русский](./README.ru.md) | [Español](./README.es.md) | [日本語](./README.ja.md)

[`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs) を基盤とした、**参加時認証（CAPTCHA）不要・単一バイナリ・8言語対応**の Rust 製 Telegram グループ対スパム・広告ボットです（Go 姉妹版: [`cloudapp3/vmbot`](https://github.com/cloudapp3/vmbot) / [`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)）。

## 主な特徴

- **8言語ネイティブ対応 (`en`, `zh`, `ru`, `es`, `ja`, `ko`, `pt`, `de`)**: 管理者の Telegram 言語設定を自動認識するほか、`/lang <コード|auto>` によるグループ単位の言語固定や、`vmbot-rs tui` 内での `l` キーによるリアルタイム言語切替に対応。
- **5ステップ対話型ウィザード (`vmbot-rs init`) + `ratatui` 管理パネル (`vmbot-rs tui`)**: `@BotFather` のプライバシー設定自動検査、`/start` ワンタップによる管理者連携、リバースプロキシ設定出力、`systemd` サービスのワンクリック導入を搭載。
- **認証不要のサイレント防御**: 外部チャンネル引用 (`external_reply`)、プロフィール・個人チャンネル誘導 (`personal_chat`)、未承認チャンネル発言 (`sender_chat`)、ストーリー転送、CAS ブラックリストをグループ内で静かに即座削除し、DM にワンクリック解除カードを送信します。

## クイックスタート

```bash
git clone https://github.com/cloudapp3/vmbot-rs.git
cd vmbot-rs
cargo build --release

sudo ./target/release/vmbot-rs init --lang ja
sudo vmbot-rs tui
```

常駐メモリは 10 MB 未満で、年額 \$10 程度の軽量 VPS で数百グループを安定保護できます。コスパの良い VPS 比較は **[VPSHub](https://vpshub.bestcheapvps.org)** をご覧ください。ライセンス: MIT。
