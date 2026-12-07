// Re-capture ONLY the four data-heavy views that loaded empty in the main run
// (agents, TI settings, vulnerabilities, ATT&CK coverage), at the readable 1152px
// viewport, waiting for their async tables to populate. No DB changes, no Fig 4.9.
// usage (wrapped by capture-r3-tables.sh):
//   ST_URL=.. CAP_EMAIL=.. CAP_PASSWORD=.. OUT=../../docs/report/r2new \
//   node e2e/report-screenshots-r3-tables.mjs
import { chromium } from '@playwright/test'
const env = process.env
const out = (name) => `${env.OUT}/${name}`
const VP = { width: 1152, height: 1500 }, DSF = 2.5

const browser = await chromium.launch()
try {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: VP, deviceScaleFactor: DSF })
  const page = await ctx.newPage()
  await page.goto(env.ST_URL)
  await page.fill('#email', env.CAP_EMAIL)
  await page.fill('#password', env.CAP_PASSWORD)
  await page.click('button[type=submit]')
  try { await page.waitForSelector('nav', { timeout: 20000 }) }
  catch { throw new Error(`login failed for ${env.CAP_EMAIL} — check the password`) }

  const allViews = [
    ['r2-agents.png',          'Agents',          6],
    ['r2-vulnerabilities.png', 'Vulnerabilities', 1],
    ['r2-attack-coverage.png', 'ATT&CK coverage', 20],
    ['r2-ti-settings.png',     'TI settings',     0],
  ]
  // ONLY=attack-coverage (or a comma list of tab names) re-captures just those.
  const only = env.ONLY ? env.ONLY.split(',').map((s) => s.trim().toLowerCase()) : null
  const views = only ? allViews.filter(([, tab]) => only.includes(tab.toLowerCase())) : allViews
  for (const [name, tab, minRows] of views) {
    await page.getByRole('button', { name: tab, exact: true }).first().click()
    await page.waitForLoadState('networkidle').catch(() => {})
    // wait for the table to actually populate (not just the header row)
    if (minRows > 0) {
      await page.waitForFunction(
        (n) => document.querySelectorAll('tbody tr, table tr').length > n, minRows,
        { timeout: 20000 },
      ).catch(() => {})
    }
    await page.waitForTimeout(3500)
    await page.screenshot({ path: out(name), fullPage: true })
    console.log('ok  ', name)
  }
  console.log('done ->', env.OUT)
} finally {
  await browser.close()
}
