// Recapture Fig 4.7 — fully enriched closed incident #496005 (now with the real, evidence-cited
// LLM investigation summary stored). TEST tenant only. Credentials come from the environment only.
// usage:
//   ST_URL=https://localhost:8443 ADMIN_EMAIL=.. ADMIN_PASSWORD=.. \
//   OUT=../../docs/report/r2 node e2e/report-fig47.mjs
import { chromium } from '@playwright/test'

const env = process.env
const INCIDENT = env.INCIDENT_ID || '496005'
const out = `${env.OUT}/r2-incident-enriched.png`

const browser = await chromium.launch()
try {
  const ctx = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 2,
  })
  const page = await ctx.newPage()
  page.on('console', (m) => console.log('  [page]', m.type(), m.text()))
  page.on('pageerror', (e) => console.log('  [pageerror]', e.message))

  await page.goto(env.ST_URL, { waitUntil: 'networkidle' })
  // wait for the SPA login form to actually mount before typing into the controlled inputs
  await page.waitForSelector('#email', { state: 'visible', timeout: 20000 })
  await page.fill('#email', env.ADMIN_EMAIL)
  await page.fill('#password', env.ADMIN_PASSWORD)
  // submit and capture the /auth/login response so a failed login is visible, not a silent timeout
  const [resp] = await Promise.all([
    page.waitForResponse((r) => r.url().includes('/auth/login'), { timeout: 20000 }),
    page.click('button[type=submit]'),
  ])
  console.log('  [login]', resp.status(), resp.url())
  if (!resp.ok()) {
    const body = await resp.text().catch(() => '')
    console.log('  [login-body]', body.slice(0, 200))
    await page.screenshot({ path: `${env.OUT}/r2-login-failed.png` })
    throw new Error(`login failed: HTTP ${resp.status()}`)
  }

  await page.waitForSelector('nav', { timeout: 30000 })
  await page.goto(`${env.ST_URL}/#/incidents/${INCIDENT}`)
  // wait for the investigation summary to render (the stored result has a SUMMARY section)
  await page.waitForSelector('text=Threat intel (', { timeout: 25000 }).catch(() => {})
  await page.waitForSelector('text=/SUMMARY|Investigation|Summary/', { timeout: 25000 }).catch(() => {})
  await page.waitForLoadState('networkidle').catch(() => {})
  await page.waitForTimeout(1500)
  await page.screenshot({ path: out, fullPage: true })
  console.log('wrote', out)
} finally {
  await browser.close()
}
