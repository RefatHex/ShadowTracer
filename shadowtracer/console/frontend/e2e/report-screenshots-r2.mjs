// R2 report screenshots of the running lab console (live, TEST tenant only).
// 1920x1080 @ deviceScaleFactor 2, full-page. Credentials come from the environment only.
// usage:
//   ST_URL=https://localhost:8443 ADMIN_EMAIL=.. ADMIN_PASSWORD=.. \
//   [VIEWER_EMAIL=.. VIEWER_PASSWORD=..] INCIDENT_ID=496013 \
//   OUT=../../docs/report/r2 node e2e/report-screenshots-r2.mjs
import { chromium } from '@playwright/test'

const env = process.env
const out = (name) => `${env.OUT}/${name}`
const INCIDENT = env.INCIDENT_ID || '496013'

async function session(browser, email, password) {
  const ctx = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 2,
  })
  const page = await ctx.newPage()
  await page.goto(env.ST_URL)
  await page.fill('#email', email)
  await page.fill('#password', password)
  await page.click('button[type=submit]')
  await page.waitForSelector('nav', { timeout: 30000 })
  return page
}

// Navigate by NavBar button label (click) or by hash (goto), then capture.
async function shot(page, name, { tab, hash, subtab, waitText } = {}) {
  try {
    if (hash !== undefined) await page.goto(`${env.ST_URL}/#/${hash}`)
    if (tab) await page.getByRole('button', { name: tab, exact: true }).first().click()
    if (subtab) await page.getByRole('button', { name: subtab, exact: true }).first().click()
    if (waitText) await page.waitForSelector(`text=${waitText}`, { timeout: 25000 }).catch(() => {})
    await page.waitForLoadState('networkidle').catch(() => {})
    await page.waitForTimeout(1200)
    await page.screenshot({ path: out(name), fullPage: true })
    console.log('ok  ', name)
  } catch (e) {
    console.log('FAIL', name, e.message)
  }
}

const browser = await chromium.launch()
try {
  // Pre-auth: login page.
  {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 2 })
    const p = await ctx.newPage()
    await p.goto(env.ST_URL)
    await p.waitForSelector('#email', { timeout: 15000 })
    await p.waitForTimeout(500)
    await p.screenshot({ path: out('r2-login.png'), fullPage: true })
    console.log('ok   r2-login.png')
    await ctx.close()
  }

  const admin = await session(browser, env.ADMIN_EMAIL, env.ADMIN_PASSWORD)
  await shot(admin, 'r2-live.png',           { tab: 'Live' })
  await shot(admin, 'r2-agents.png',         { tab: 'Agents' })
  await shot(admin, 'r2-alerts.png',         { tab: 'Alerts' })
  await shot(admin, 'r2-incidents.png',      { tab: 'Incidents' })
  await shot(admin, 'r2-incident-detail.png',{ hash: `incidents/${INCIDENT}`, waitText: 'Threat intel (' })
  await shot(admin, 'r2-attack-library.png', { tab: 'Attack library' })
  await shot(admin, 'r2-campaigns.png',      { tab: 'Campaigns' })
  await shot(admin, 'r2-attack-coverage.png',{ tab: 'ATT&CK coverage' })
  await shot(admin, 'r2-vulnerabilities.png',{ tab: 'Vulnerabilities' })
  await shot(admin, 'r2-threat-intel.png',   { tab: 'Threat intel' })
  await shot(admin, 'r2-ti-settings.png',    { tab: 'TI settings' })
  await shot(admin, 'r2-about.png',          { tab: 'About' })

  // SOAR tabs.
  await shot(admin, 'r2-soar-approvals.png', { hash: 'soar', subtab: 'Approvals' })
  await shot(admin, 'r2-soar-history.png',   { subtab: 'Action history' })
  await shot(admin, 'r2-soar-playbooks.png', { subtab: 'Playbooks' })
  await shot(admin, 'r2-soar-assets.png',    { subtab: 'Asset levels' })
  await shot(admin, 'r2-soar-settings.png',  { subtab: 'Settings' })

  // Viewer role (read-only), only if creds provided.
  if (env.VIEWER_EMAIL && env.VIEWER_PASSWORD) {
    const viewer = await session(browser, env.VIEWER_EMAIL, env.VIEWER_PASSWORD)
    await shot(viewer, 'r2-ti-settings-viewer.png', { tab: 'TI settings', waitText: 'Read-only' })
    await shot(viewer, 'r2-soar-viewer.png',        { hash: 'soar' })
  } else {
    console.log('skip  viewer shots (no VIEWER_EMAIL/VIEWER_PASSWORD)')
  }

  console.log('done ->', env.OUT)
} finally {
  await browser.close()
}
