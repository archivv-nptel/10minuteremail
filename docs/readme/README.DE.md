<!-- markdownlint-disable-file MD033 MD045 -->
# 10 Minute REmail

<p align="center">
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/de/index.md" target="_blank">
    <img alt="Dokumentation" src="https://img.shields.io/badge/docs-grey?logo=vitepress">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/releases/latest" target="_blank">
    <img alt="GitHub-Release" src="https://img.shields.io/github/v/release/archivv-nptel/10minuteremail">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/LICENSE" target="_blank">
    <img alt="MIT License" src="https://img.shields.io/github/license/archivv-nptel/10minuteremail">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/graphs/contributors" target="_blank">
   <img alt="Mitwirkende" src="https://img.shields.io/github/contributors/archivv-nptel/10minuteremail">
  </a>
  <img alt="Vorwiegende Programmiersprache" src="https://img.shields.io/github/languages/top/archivv-nptel/10minuteremail">
  <img alt="Letzter Commit" src="https://img.shields.io/github/last-commit/archivv-nptel/10minuteremail">
</p>

<p align="center">
  <a href="../../README.md">English</a> |
  <a href="../../README.ZH-CN.md">简体中文</a> |
  <a href="README.JA.md">日本語</a> |
  <a href="README.ES.md">Español</a> |
  <a href="README.PT-BR.md">Português (Brasil)</a> |
  <strong>Deutsch</strong>
</p>

<p align="center">
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/de/guide/quick-start.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#de-guide"><img src="../assets/readme/buttons.svg#de-guide" width="196" height="36" alt="Bereitstellungsanleitung"></picture></a>
</p>

> Dieses Projekt ist für Lernzwecke und den persönlichen Gebrauch bestimmt. Eine rechtswidrige Verwendung ist untersagt. Für die Folgen bist du selbst verantwortlich.

**Ein voll ausgestatteter Dienst für temporäre E-Mail-Adressen!**

- **Kostenlos** – Läuft mit den kostenlosen Diensten von Cloudflare.
- **Schnell** – Rust und WebAssembly übernehmen die Nachrichtenanalyse.
- **Responsive Oberfläche** – Funktioniert sowohl auf Mobilgeräten als auch am Computer und unterstützt mehrere Sprachen.
- **Postfachpasswort** – Jede Adresse lässt sich mit einem eigenen Passwort schützen.
- **KI-Agenten** – Über den mitgelieferten [`10minuteremail-agent-mail`](../../skills/10minuteremail-agent-mail/SKILL.md) können Agenten auf Postfächer zugreifen.
- **Mobile Verwaltung** – Mit [CloudMail](https://github.com/Lur1N77777/CloudMail) lassen sich Dienst und Postfächer unter Android verwalten.

<details>
<summary>GitHub-Sterne im Zeitverlauf</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date&theme=dark" />
  <source media="(prefers-color-scheme: light)" srcset="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date" />
  <img alt="GitHub-Sterne im Zeitverlauf" src="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date" />
</picture>

</details>

<details>
<summary>Inhalt</summary>

- [10 Minute REmail](#10-minute-remail)
  - [Bereitstellung](#bereitstellung)
  - [Posteingang](#posteingang)
  - [Funktionen](#funktionen)
  - [Technische Architektur](#technische-architektur)
  - [Änderungsprotokoll](#änderungsprotokoll)

</details>

## Bereitstellung

<p>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/de/guide/cli/pre-requisite.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#de-terminal"><img src="../assets/readme/buttons.svg#de-terminal" width="170" height="36" alt="Per CLI bereitstellen"></picture></a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/de/guide/ui/d1.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#de-cloudflare"><img src="../assets/readme/buttons.svg#de-cloudflare" width="285" height="36" alt="Per Cloudflare-Dashboard bereitstellen"></picture></a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/de/guide/actions/github-action.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#de-github-actions"><img src="../assets/readme/buttons.svg#de-github-actions" width="243" height="36" alt="Mit GitHub Actions bereitstellen"></picture></a>
</p>

[Dokumentation](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/de/index.md) | [Funktionsübersicht](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/de/guide/feature/overview.md)

## Posteingang

![Posteingang mit einer Beispielnachricht](../../vitepress-docs/docs/public/screenshots/inbox-de.webp)

## Funktionen

- **E-Mail** — Nachrichten mit Anhängen lesen, suchen, weiterleiten und senden. KI kann Codes extrahieren, Nachrichten zusammenfassen und übersetzen.
- **Adressen und Benutzerkonten** — Postfächer auf eigenen Domains erstellen, mit Passwörtern schützen und mit Konten verknüpfen, die OAuth2 oder Passkeys unterstützen.
- **Verwaltung** — Rollen, Versandberechtigungen, Spamschutz und geplante Bereinigung konfigurieren.
- **Integrationen** — Anbindung per SMTP, IMAP, Telegram, Webhooks, S3-kompatiblem Speicher oder KI-Agenten.
- Die Oberfläche unterstützt sechs Sprachen: Englisch, vereinfachtes Chinesisch, Japanisch, Spanisch, brasilianisches Portugiesisch und Deutsch.
- Die Worker-API liefert Meldungen auf Englisch und vereinfachtem Chinesisch. Für andere Sprachen verwendet sie Englisch.

[Alle Funktionen](../features/FEATURES.DE.md) · [Bebilderte Funktionsübersicht](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/de/guide/feature/overview.md)

## Technische Architektur

- **Weboberfläche** — Posteingang und Adminbereich verwenden Vue 3, Vite und TypeScript und laufen auf Cloudflare Pages. Pages Functions leiten API-Anfragen an den Worker weiter.
- **E-Mail und API** — Cloudflare Email Routing stellt eingehende Nachrichten an den in TypeScript geschriebenen Worker zu. Der Worker verwaltet Postfächer, Benutzerkonten und die Admin-API.
- **Daten und Speicher** — D1 speichert Nachrichten und Postfacheinträge. KV hält Einstellungen wie globale Absenderfilter vor. Bei entsprechender Konfiguration lassen sich Anhänge über einen S3-kompatiblen Speicher wie R2 herunterladen.
- **Parsing und E-Mail-Clients** — Das Rust-WebAssembly-Modul liest MIME-Nachrichten. Ein optionaler Python-Proxy verbindet standardkonforme SMTP- und IMAP-Clients mit der Worker-API.

[Systemarchitektur, Technologien und Komponenten](../architecture/ARCHITECTURE.DE.md)

## Änderungsprotokoll

Die letzten Änderungen stehen im [Änderungsprotokoll](../changelog/CHANGELOG.DE.md).
