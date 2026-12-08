<!-- markdownlint-disable-file MD033 MD045 -->
# 10 Minute REmail

<p align="center">
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/en/index.md" target="_blank">
    <img alt="docs" src="https://img.shields.io/badge/docs-grey?logo=vitepress">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/releases/latest" target="_blank">
    <img alt="GitHub release" src="https://img.shields.io/github/v/release/archivv-nptel/10minuteremail">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/LICENSE" target="_blank">
    <img alt="MIT License" src="https://img.shields.io/github/license/archivv-nptel/10minuteremail">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/graphs/contributors" target="_blank">
   <img alt="GitHub contributors" src="https://img.shields.io/github/contributors/archivv-nptel/10minuteremail">
  </a>
  <img alt="GitHub top language" src="https://img.shields.io/github/languages/top/archivv-nptel/10minuteremail">
  <img alt="GitHub commit" src="https://img.shields.io/github/last-commit/archivv-nptel/10minuteremail">
</p>

<p align="center">
  <strong>English</strong> |
  <a href="README.ZH-CN.md">简体中文</a> |
  <a href="docs/readme/README.JA.md">日本語</a> |
  <a href="docs/readme/README.ES.md">Español</a> |
  <a href="docs/readme/README.PT-BR.md">Português (Brasil)</a> |
  <a href="docs/readme/README.DE.md">Deutsch</a>
</p>

<p align="center">
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/en/guide/quick-start.md"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/buttons-dark.svg#en-guide"><img src="docs/assets/readme/buttons.svg#en-guide" width="162" height="36" alt="Deployment guide"></picture></a>
</p>

> This project is for learning and personal use only. Please do not use it for any illegal activities, or you will be responsible for the consequences.

**A fully-featured temporary email service!**

- **Completely Free** - Built on Cloudflare's free services with zero cost
- **High Performance** - Rust WASM email parsing for extremely fast response
- **Modern UI** - Responsive design with multi-language support and easy operation
- **Address Password** - Support setting individual passwords for email addresses to enhance security
- **Agent-friendly** - Built-in mailbox [`skill`](skills/10minuteremail-agent-mail/SKILL.md) for AI agents
- **Mobile admin** - Community client [CloudMail](https://github.com/Lur1N77777/CloudMail) for Android admin and mailbox management

<details>
<summary>Star History</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date&theme=dark" />
  <source media="(prefers-color-scheme: light)" srcset="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date" />
  <img alt="Star History Chart" src="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date" />
</picture>

</details>

<details>
<summary>Table of Contents</summary>

- [10 Minute REmail](#10-minute-remail)
  - [Deployment Documentation - Quick Start](#deployment-documentation---quick-start)
  - [Inbox screenshot](#inbox-screenshot)
  - [Core Features](#core-features)
  - [Technical Architecture](#technical-architecture)
  - [Changelog](#changelog)

</details>

## Deployment Documentation - Quick Start

[Standalone setup, local development and Cloudflare deployment](docs/standalone-setup.md)

<p>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/en/guide/cli/pre-requisite.md"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/buttons-dark.svg#en-terminal"><img src="docs/assets/readme/buttons.svg#en-terminal" width="168" height="36" alt="Deploy with the CLI"></picture></a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/en/guide/ui/d1.md"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/buttons-dark.svg#en-cloudflare"><img src="docs/assets/readme/buttons.svg#en-cloudflare" width="259" height="36" alt="Deploy with Cloudflare Dashboard"></picture></a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/en/guide/actions/github-action.md"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/buttons-dark.svg#en-github-actions"><img src="docs/assets/readme/buttons.svg#en-github-actions" width="217" height="36" alt="Deploy with GitHub Actions"></picture></a>
</p>

[Documentation](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/en/index.md) | [Feature guide](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/en/guide/feature/overview.md)

## Inbox screenshot

![Inbox with a sample message in English](vitepress-docs/docs/public/screenshots/inbox-en.webp)

## Core Features

- **Mail** — Read, search, forward and send mail with attachments. Use AI to extract codes, summarize or translate messages.
- **Addresses and accounts** — Create mailboxes on your domains, protect them with passwords, and link them to accounts with OAuth2 or passkey sign-in.
- **Administration** — Manage roles, sending permissions, spam controls and scheduled cleanup.
- **Integrations** — Use SMTP and IMAP, Telegram, webhooks, S3-compatible storage or an AI agent.
- Web interface (6): English, Simplified Chinese, Japanese, Spanish, Brazilian Portuguese and German.
- Worker API messages (2): English and Simplified Chinese. Other requested languages fall back to English.

[Full feature list](docs/features/FEATURES.md) · [Illustrated feature guide](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/en/guide/feature/overview.md)

## Technical Architecture

- **Web interface** — Vue 3, Vite and TypeScript power the inbox and admin console on Cloudflare Pages. Pages Functions forward API requests to the Worker.
- **Mail and API** — Cloudflare Email Routing delivers incoming messages to the TypeScript Worker. The Worker handles mailbox operations, user accounts and admin APIs.
- **Storage** — D1 stores mail and mailbox records. KV holds settings such as global sender filters, and attachment downloads can use S3-compatible storage such as R2 when configured.
- **Parsing and mail clients** — The Rust WebAssembly module parses MIME messages. An optional Python proxy connects standard SMTP and IMAP clients to the Worker API.

[System architecture, tech stack and components](docs/architecture/ARCHITECTURE.md)

## Changelog

See [CHANGELOG](CHANGELOG.md) for the latest updates.
