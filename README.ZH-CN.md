<!-- markdownlint-disable-file MD033 MD045 -->
# 10 Minute REmail

<p align="center">
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/zh/index.md" target="_blank">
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
  <a href="README.md">English</a> |
  <strong>简体中文</strong> |
  <a href="docs/readme/README.JA.md">日本語</a> |
  <a href="docs/readme/README.ES.md">Español</a> |
  <a href="docs/readme/README.PT-BR.md">Português (Brasil)</a> |
  <a href="docs/readme/README.DE.md">Deutsch</a>
</p>

<p align="center">
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/zh/guide/quick-start.md"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/buttons-dark.svg#zh-guide"><img src="docs/assets/readme/buttons.svg#zh-guide" width="101" height="36" alt="部署指南"></picture></a>
</p>

> 本项目仅供学习和个人用途，请勿将其用于任何违法行为，否则后果自负。

**一个功能完整的临时邮箱服务！**

- **完全免费** - 基于 Cloudflare 免费服务构建，零成本运行
- **高性能** - Rust WASM 邮件解析，响应速度极快
- **现代化界面** - 响应式设计，支持多语言，操作简便
- **地址密码** - 支持为邮箱地址设置独立密码，增强安全性
- **Agent 友好** - 内置邮箱 [`skill`](skills/10minuteremail-agent-mail/SKILL.md)，方便 AI agent 使用邮箱
- **移动端管理** - 社区客户端 [CloudMail](https://github.com/Lur1N77777/CloudMail)，支持 Android 管理后台和邮箱管理

<details>
<summary>Star History</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date&theme=dark" />
  <source media="(prefers-color-scheme: light)" srcset="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date" />
  <img alt="Star History Chart" src="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date" />
</picture>

</details>

<details>
<summary>目录</summary>

- [10 Minute REmail](#10-minute-remail)
  - [部署文档 - 快速开始](#部署文档---快速开始)
  - [收件箱截图](#收件箱截图)
  - [核心功能](#核心功能)
  - [技术架构](#技术架构)
  - [更新日志](#更新日志)

</details>

## 部署文档 - 快速开始

<p>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/zh/guide/cli/pre-requisite.md"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/buttons-dark.svg#zh-terminal"><img src="docs/assets/readme/buttons.svg#zh-terminal" width="140" height="36" alt="使用命令行部署"></picture></a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/zh/guide/ui/d1.md"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/buttons-dark.svg#zh-cloudflare"><img src="docs/assets/readme/buttons.svg#zh-cloudflare" width="211" height="36" alt="使用 Cloudflare 控制台部署"></picture></a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/zh/guide/actions/github-action.md"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/buttons-dark.svg#zh-github-actions"><img src="docs/assets/readme/buttons.svg#zh-github-actions" width="199" height="36" alt="使用 GitHub Actions 部署"></picture></a>
</p>

[部署文档](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/zh/index.md) | [功能介绍](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/zh/guide/feature/overview.md)

## 收件箱截图

![简体中文收件箱和示例邮件](vitepress-docs/docs/public/screenshots/inbox-zh.webp)

## 核心功能

- **邮件收发** · 搜索、转发和发送带附件的邮件，支持 AI 提取验证码、摘要和翻译。
- **邮箱与账号** · 用自己的域名创建邮箱，设置邮箱密码，并通过 OAuth2 或通行密钥登录账号、绑定邮箱。
- **管理后台** · 配置角色、发信权限、反垃圾规则和定时清理。
- **集成** · 支持 SMTP、IMAP、Telegram、Webhook、S3 兼容存储和 AI Agent。
- 前端界面支持 6 种语言：英语、简体中文、日语、西班牙语、巴西葡萄牙语和德语。
- 后端 API 消息支持 2 种语言：英语和简体中文。请求其他语言时返回英语。

[完整功能清单](docs/features/FEATURES.ZH-CN.md) · [功能图解](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/zh/guide/feature/overview.md)

## 技术架构

- **网页界面** — 收件箱和管理后台使用 Vue 3、Vite 与 TypeScript，部署在 Cloudflare Pages。Pages Functions 将 API 请求转发给 Worker。
- **邮件与 API** — Cloudflare Email Routing 将入站邮件交给 TypeScript Worker，由 Worker 处理邮箱操作、用户账号和管理 API。
- **数据存储** — D1 存储邮件和邮箱记录，KV 保存全局发件人屏蔽等设置。配置后可通过兼容 S3 的存储（例如 R2）下载附件。
- **邮件解析与客户端** — Rust WebAssembly 模块解析 MIME 邮件。可选的 Python 代理让标准 SMTP 和 IMAP 客户端通过 Worker API 使用邮箱。

[系统架构、技术栈与组件](docs/architecture/ARCHITECTURE.ZH-CN.md)

## 更新日志

查看 [CHANGELOG](CHANGELOG.ZH-CN.md) 了解最新更新内容。
