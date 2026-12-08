import { defineConfig, type HeadConfig } from 'vitepress'
import { zh } from './zh'
import { en } from './en'
import { searchLocales } from './search'
import { ja } from './ja'
import { es } from './es'
import { ptBR } from './pt-BR'
import { de } from './de'

const siteUrl = process.env.DOCS_SITE_URL?.replace(/\/$/, '')
const locales = {
  zh: { label: '简体中文', ...zh },
  en: { label: 'English', ...en },
  ja: { label: '日本語', ...ja },
  es: { label: 'Español', ...es },
  'pt-BR': { label: 'Português (Brasil)', ...ptBR },
  de: { label: 'Deutsch', ...de },
}

export default defineConfig({
  title: "10 Minute REmail Docs",
  description: 'CloudFlare 免费收发临时域名邮箱 | Free temporary domain email on CloudFlare',
  lang: 'zh-CN',
  cleanUrls: true,
  lastUpdated: true,
  locales,
  head: [
    ['link', { rel: 'icon', type: 'image/png', href: '/logo.png' }],
    ['meta', { name: 'theme-color', content: '#5f67ee' }],
    ['meta', { name: 'robots', content: 'index, follow' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: '10 Minute REmail' }],
    ['meta', { name: 'twitter:card', content: 'summary' }],
  ],
  transformPageData(pageData) {
    if (pageData.relativePath.includes('/guide/features/')) {
      return { filePath: pageData.relativePath.replace('/guide/features/', '/guide/feature/') }
    }
  },
  transformHead({ pageData, siteData }) {
    const [lang, ...parts] = pageData.relativePath.replace('/guide/features/', '/guide/feature/').split('/')
    const isRoot = pageData.relativePath === 'index.md'
    if (!siteUrl || (!isRoot && !(lang in locales))) return []
    const path = parts.join('/').replace(/(^|\/)index\.md$/, '$1').replace(/\.md$/, '')
    const canonical = siteUrl + '/' + (isRoot ? 'zh' : lang) + '/' + path
    const title = pageData.title ? pageData.title + ' | ' + siteData.title : siteData.title
    const description = pageData.description || (isRoot && zh.description) || siteData.description
    const alternate = (language: string, href: string): HeadConfig =>
      ['link', { rel: 'alternate', hreflang: language, href }]
    return [
      ['meta', { property: 'og:image', content: siteUrl + '/logo.png' }],
      ['meta', { name: 'twitter:image', content: siteUrl + '/logo.png' }],
      ['link', { rel: 'canonical', href: canonical }],
      ['meta', { property: 'og:title', content: title }],
      ['meta', { property: 'og:url', content: canonical }],
      ['meta', { name: 'twitter:title', content: title }],
      ['meta', { name: 'twitter:description', content: description }],
      ...(isRoot ? (zh.head ?? []) : []),
      ...Object.entries(locales).map(([key, locale]) => alternate(locale.lang ?? key, siteUrl + '/' + key + '/' + path)),
      alternate('x-default', siteUrl + '/zh/' + path),
    ]
  },
  sitemap: siteUrl ? {
    hostname: siteUrl,
    transformItems(items) {
      return items.filter((item) => !item.url.includes('migration') && !item.url.includes('/guide/features/'))
    }
  } : undefined,
  themeConfig: {
    logo: { src: '/logo.png', width: 24, height: 24 },
    search: { provider: 'local', options: { locales: searchLocales } },
    socialLinks: [
      {
        icon: 'github',
        link: 'https://github.com/archivv-nptel/10minuteremail'
      }
    ]
  }
})
