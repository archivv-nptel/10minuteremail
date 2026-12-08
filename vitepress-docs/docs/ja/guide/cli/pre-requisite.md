# 前提条件 {#prerequisites}

## wranglerのインストール {#installing-wrangler}

wranglerをインストールする

```bash
npm install -g pnpm@10 wrangler
```

## プロジェクトをクローンする {#clone-the-project}

```bash
git clone https://github.com/archivv-nptel/10minuteremail.git
cd 10minuteremail
# Switch to the latest tag or the branch you want to deploy, you can also use the main branch directly
# git checkout $(git describe --tags $(git rev-list --tags --max-count=1))
```
