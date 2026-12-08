<!-- markdownlint-disable-file MD033 MD045 -->
# 10 Minute REmail

<p align="center">
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/pt-BR/index.md" target="_blank">
    <img alt="Documentação" src="https://img.shields.io/badge/docs-grey?logo=vitepress">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/releases/latest" target="_blank">
    <img alt="Versão no GitHub" src="https://img.shields.io/github/v/release/archivv-nptel/10minuteremail">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/LICENSE" target="_blank">
    <img alt="MIT License" src="https://img.shields.io/github/license/archivv-nptel/10minuteremail">
  </a>
  <a href="https://github.com/archivv-nptel/10minuteremail/graphs/contributors" target="_blank">
   <img alt="Colaboradores" src="https://img.shields.io/github/contributors/archivv-nptel/10minuteremail">
  </a>
  <img alt="Linguagem principal" src="https://img.shields.io/github/languages/top/archivv-nptel/10minuteremail">
  <img alt="Último commit" src="https://img.shields.io/github/last-commit/archivv-nptel/10minuteremail">
</p>

<p align="center">
  <a href="../../README.md">English</a> |
  <a href="../../README.ZH-CN.md">简体中文</a> |
  <a href="README.JA.md">日本語</a> |
  <a href="README.ES.md">Español</a> |
  <strong>Português (Brasil)</strong> |
  <a href="README.DE.md">Deutsch</a>
</p>

<p align="center">
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/pt-BR/guide/quick-start.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#pt-br-guide"><img src="../assets/readme/buttons.svg#pt-br-guide" width="175" height="36" alt="Guia de implantação"></picture></a>
</p>

> Este projeto destina-se ao aprendizado e ao uso pessoal. Não o utilize em atividades ilegais. Você é responsável pelas consequências do uso.

**Um serviço completo de e-mail temporário!**

- **Sem custo** — Usa os serviços gratuitos da Cloudflare.
- **Desempenho** — Processa as mensagens com Rust e WebAssembly.
- **Interface responsiva** — Funciona em celulares e computadores e oferece vários idiomas.
- **Senha por caixa postal** — Proteja cada endereço individualmente.
- **Agentes de IA** — Acessam a caixa postal com a [`10minuteremail-agent-mail`](../../skills/10minuteremail-agent-mail/SKILL.md) incluída.
- **Administração móvel** — Use o [CloudMail](https://github.com/Lur1N77777/CloudMail) para administrar o serviço e as caixas postais pelo Android.

<details>
<summary>Histórico de estrelas no GitHub</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date&theme=dark" />
  <source media="(prefers-color-scheme: light)" srcset="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date" />
  <img alt="Histórico de estrelas no GitHub" src="https://star-history.dera.page/svg?repos=archivv-nptel/10minuteremail&type=Date" />
</picture>

</details>

<details>
<summary>Índice</summary>

- [10 Minute REmail](#10-minute-remail)
  - [Guia de implantação](#guia-de-implantação)
  - [Captura da caixa de entrada](#captura-da-caixa-de-entrada)
  - [Principais recursos](#principais-recursos)
  - [Arquitetura técnica](#arquitetura-técnica)
  - [Histórico de alterações](#histórico-de-alterações)

</details>

## Guia de implantação

<p>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/pt-BR/guide/cli/pre-requisite.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#pt-br-terminal"><img src="../assets/readme/buttons.svg#pt-br-terminal" width="160" height="36" alt="Implantar pela CLI"></picture></a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/pt-BR/guide/ui/d1.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#pt-br-cloudflare"><img src="../assets/readme/buttons.svg#pt-br-cloudflare" width="264" height="36" alt="Implantar pelo painel da Cloudflare"></picture></a>
  <a href="https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/pt-BR/guide/actions/github-action.md"><picture><source media="(prefers-color-scheme: dark)" srcset="../assets/readme/buttons-dark.svg#pt-br-github-actions"><img src="../assets/readme/buttons.svg#pt-br-github-actions" width="232" height="36" alt="Implantar com GitHub Actions"></picture></a>
</p>

[Documentação](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/pt-BR/index.md) | [Guia de recursos](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/pt-BR/guide/feature/overview.md)

## Captura da caixa de entrada

![Caixa de entrada com uma mensagem de exemplo](../../vitepress-docs/docs/public/screenshots/inbox-pt-BR.webp)

## Principais recursos

- **E-mail** — Leia, pesquise, encaminhe e envie mensagens com anexos. Use IA para extrair códigos, resumir e traduzir mensagens.
- **Endereços e contas** — Crie caixas postais nos seus domínios, proteja-as com senhas e vincule-as a contas com OAuth2 ou chaves de acesso.
- **Administração** — Configure funções, permissões de envio, filtros de spam e a limpeza agendada.
- **Integrações** — Use SMTP, IMAP, Telegram, webhooks, armazenamento compatível com S3 ou agentes de IA.
- A interface oferece seis idiomas: inglês, chinês simplificado, japonês, espanhol, português do Brasil e alemão.
- As mensagens da API do Worker estão disponíveis em inglês e chinês simplificado. Para os demais idiomas, a API usa o inglês.

[Lista completa de recursos](../features/FEATURES.PT-BR.md) · [Guia ilustrado de recursos](https://github.com/archivv-nptel/10minuteremail/blob/main/vitepress-docs/docs/pt-BR/guide/feature/overview.md)

## Arquitetura técnica

- **Interface web** — A caixa de entrada e o painel administrativo usam Vue 3, Vite e TypeScript no Cloudflare Pages. Pages Functions encaminha as requisições de API ao Worker.
- **E-mail e API** — Cloudflare Email Routing entrega mensagens recebidas ao Worker escrito em TypeScript. O Worker gerencia caixas de e-mail, contas e a API de administração.
- **Dados e armazenamento** — O D1 armazena mensagens e registros de caixas de e-mail. O KV guarda configurações como os filtros globais de remetentes. Quando configurado, o armazenamento compatível com S3, como o R2, permite baixar anexos.
- **Análise e clientes de e-mail** — O módulo Rust WebAssembly analisa mensagens MIME. Um proxy Python opcional conecta clientes SMTP e IMAP padrão à API do Worker.

[Arquitetura, tecnologias e componentes](../architecture/ARCHITECTURE.PT-BR.md)

## Histórico de alterações

Consulte as novidades em [Histórico de alterações](../changelog/CHANGELOG.PT-BR.md).
