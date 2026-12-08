<!-- markdownlint-disable-file MD033 MD045 -->
# 10 Minute REmail

<p align="center">
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/ja/index.md" target="_blank">
    <img alt="ドキュメント" src="https://img.shields.io/badge/docs-grey?logo=vitepress">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/releases/latest" target="_blank">
    <img alt="GitHub リリース" src="https://img.shields.io/github/v/release/archivv-nptel/10minuteremail">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/LICENSE" target="_blank">
    <img alt="MIT License" src="https://img.shields.io/github/license/archivv-nptel/10minuteremail">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/graphs/contributors" target="_blank">
   <img alt="コントリビューター" src="https://img.shields.io/github/contributors/archivv-nptel/10minuteremail">
  </a>
  <img alt="主な使用言語" src="https://img.shields.io/github/languages/top/archivv-nptel/10minuteremail">
  <img alt="最終コミット" src="https://img.shields.io/github/last-commit/archivv-nptel/10minuteremail">
</p>

<p align="center">
  <a href="../../README.md">English</a> |
  <a href="../../README.ZH-CN.md">简体中文</a> |
  <strong>日本語</strong> |
  <a href="README.ES.md">Español</a> |
  <a href="README.PT-BR.md">Português (Brasil)</a> |
  <a href="README.DE.md">Deutsch</a>
</p>

<p align="center">
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/ja/guide/quick-start.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#ja-guide"><img src="../assets/readme/buttons.svg#ja-guide" width="140" height="36" alt="デプロイガイド"></picture></a>
</p>

> 本プロジェクトは学習および個人利用のみを目的としています。違法行為には使用しないでください。使用した場合、その結果については利用者自身が責任を負うものとします。

**ひと通りの機能がそろった一時メールサービス！**

- **完全無料** - Cloudflare の無料サービス上に構築され、運用コストはかかりません
- **高性能** - Rust WASM によるメール解析で極めて高速に応答します
- **モダンな UI** - 多言語対応のレスポンシブデザインで、簡単に操作できます
- **アドレスパスワード** - メールアドレスごとに個別のパスワードを設定し、セキュリティを強化できます
- **Agent フレンドリー** - AI agent がメールボックスを利用できる組み込みの [`skill`](../../skills/10minuteremail-agent-mail/SKILL.md) を提供します
- **モバイル管理** - Android の管理画面とメールボックス管理に対応したコミュニティクライアント [CloudMail](https://github.com/Lur1N77777/CloudMail) を利用できます

<details>
<summary>GitHub スターの推移</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date&theme=dark" />
  <source media="(prefers-color-scheme: light)" srcset="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date" />
  <img alt="GitHub スターの推移" src="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date" />
</picture>

</details>

<details>
<summary>目次</summary>

- [10 Minute REmail](#10-minute-remail)
  - [デプロイドキュメント - クイックスタート](#デプロイドキュメント---クイックスタート)
  - [受信トレイのスクリーンショット](#受信トレイのスクリーンショット)
  - [主な機能](#主な機能)
  - [技術アーキテクチャ](#技術アーキテクチャ)
  - [変更履歴](#変更履歴)

</details>

## デプロイドキュメント - クイックスタート

<p>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/ja/guide/cli/pre-requisite.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#ja-terminal"><img src="../assets/readme/buttons.svg#ja-terminal" width="137" height="36" alt="CLI でデプロイ"></picture></a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/ja/guide/ui/d1.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#ja-cloudflare"><img src="../assets/readme/buttons.svg#ja-cloudflare" width="273" height="36" alt="Cloudflare ダッシュボードでデプロイ"></picture></a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/ja/guide/actions/github-action.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#ja-github-actions"><img src="../assets/readme/buttons.svg#ja-github-actions" width="209" height="36" alt="GitHub Actions でデプロイ"></picture></a>
</p>

[ドキュメント](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/ja/index.md) | [機能ガイド](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/ja/guide/feature/overview.md)

## 受信トレイのスクリーンショット

![日本語の受信トレイとサンプルメール](../../vitepress-docs/docs/public/screenshots/inbox-ja.webp)

## 主な機能

- **メール** — 添付付きの送受信、検索、転送に加え、AI による認証コード抽出、要約、翻訳が使えます。
- **アドレスとアカウント** — 独自ドメインにパスワード付きのメールボックスを作成し、OAuth2 やパスキーでログインできるアカウントに紐付けます。
- **管理** — ロール、送信権限、スパム対策、定期クリーンアップを設定できます。
- **連携** — SMTP、IMAP、Telegram、Webhook、S3 互換ストレージ、AI エージェントに対応します。
- 画面は英語、簡体字中国語、日本語、スペイン語、ブラジルポルトガル語、ドイツ語の6言語に対応します。
- Worker API のメッセージは英語と簡体字中国語の2言語に対応し、それ以外の言語では英語を返します。

[すべての機能](../features/FEATURES.JA.md) · [画面付きの機能ガイド](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/ja/guide/feature/overview.md)

## 技術アーキテクチャ

- **Web インターフェース** — Vue 3、Vite、TypeScript で構築した受信トレイと管理画面は Cloudflare Pages で動作します。Pages Functions が API リクエストを Worker に転送します。
- **メール処理と API** — Cloudflare Email Routing が受信メールを TypeScript 製の Worker に配信します。Worker はメールボックス操作、ユーザーアカウント、管理 API を処理します。
- **データストレージ** — D1 はメールとメールボックスのレコードを保存し、KV は全体に適用する送信者ブロックなどの設定を保持します。設定すると、R2 などの S3 互換ストレージ経由で添付ファイルをダウンロードできます。
- **メール解析とクライアント** — Rust WebAssembly モジュールが MIME メールを解析します。オプションの Python プロキシを使うと、標準の SMTP・IMAP クライアントを Worker API に接続できます。

[システム構成・技術スタック・コンポーネント](../architecture/ARCHITECTURE.JA.md)

## 変更履歴

最新の更新内容については [変更履歴](../changelog/CHANGELOG.JA.md) を参照してください。
