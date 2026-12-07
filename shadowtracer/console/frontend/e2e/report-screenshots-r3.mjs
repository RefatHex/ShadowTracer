// R3 report screenshots of the running lab console (live, TEST tenant only).
// Narrow viewport (1152 CSS px = the app's max-w-6xl content width) @ dSF 2.5 so body
// text is larger when the full-width capture is placed in an A4 text column.
// Also captures Fig 4.9: a real pending approval + the genuine four-eyes refusal.
// Credentials come from the environment only (the wrapper prompts with `read -s`).
// usage (see run-fig-capture.sh):
//   ST_URL=https://localhost:8443 CAP_EMAIL=approver@test.lab CAP_PASSWORD=.. \
//   INCIDENT_ID=496013 OUT=../../docs/report/r2new node e2e/report-screenshots-r3.mjs
import { chromium } from '@playwright/test'

const env = process.env
const out = (name) => `${env.OUT}/${name}`
const INCIDENT = env.INCIDENT_ID || '496013'
const VP = { width: 1152, height: 1500 }
const DSF = 2.5

async function session(browser, email, password) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: VP, deviceScaleFactor: DSF })
  const page = await ctx.newPage()
  await page.goto(env.ST_URL)
  await page.fill('#email', email)
  await page.fill('#password', password)
  await page.click('button[type=submit]')
  try {
    await page.waitForSelector('nav', { timeout: 20000 })
  } catch {
    const stillLogin = await page.$('#email')
    if (stillLogin) throw new Error(`login failed for ${email} — check the password (still on the login page)`)
    throw new Error(`login for ${email} did not reach the console (no nav)`)
  }
  return page
}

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
  // Login page (pre-auth).
  {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: VP, deviceScaleFactor: DSF })
    const p = await ctx.newPage()
    await p.goto(env.ST_URL)
    await p.waitForSelector('#email', { timeout: 15000 })
    await p.waitForTimeout(500)
    await p.screenshot({ path: out('r2-login.png'), fullPage: true })
    console.log('ok   r2-login.png')
    await ctx.close()
  }

  const admin = await session(browser, env.CAP_EMAIL, env.CAP_PASSWORD)
  await shot(admin, 'r2-live.png',           { tab: 'Live' })
  await shot(admin, 'r2-agents.png',         { tab: 'Agents' })
  await shot(admin, 'r2-alerts.png',         { tab: 'Alerts' })
  await shot(admin, 'r2-incidents.png',      { tab: 'Incidents' })
  await shot(admin, 'r2-incident-detail.png',{ hash: `incidents/${INCIDENT}`, waitText: 'Threat intel (' })
  await shot(admin, 'r2-incident-enriched.png',{ hash: `incidents/${env.ENRICHED_ID || '496005'}`, waitText: 'Model assessment' })
  await shot(admin, 'r2-attack-library.png', { tab: 'Attack library' })
  await shot(admin, 'r2-campaigns.png',      { tab: 'Campaigns' })
  await shot(admin, 'r2-attack-coverage.png',{ tab: 'ATT&CK coverage' })
  await shot(admin, 'r2-vulnerabilities.png',{ tab: 'Vulnerabilities' })
  await shot(admin, 'r2-threat-intel.png',   { tab: 'Threat intel' })
  await shot(admin, 'r2-ti-settings.png',    { tab: 'TI settings' })
  await shot(admin, 'r2-about.png',          { tab: 'About' })

  // SOAR tabs.
  await shot(admin, 'r2-soar-history.png',   { hash: 'soar', subtab: 'Action history' })
  await shot(admin, 'r2-soar-playbooks.png', { subtab: 'Playbooks' })
  await shot(admin, 'r2-soar-assets.png',    { subtab: 'Asset levels' })
  await shot(admin, 'r2-soar-settings.png',  { subtab: 'Settings' })

  // Fig 4.9 — four-eyes. The wrapper seeded one pending block_ip approval owned by this
  // same user, so approving it must be refused (approver == playbook owner).
  try {
    await admin.goto(`${env.ST_URL}/#/soar`)
    await admin.getByRole('button', { name: 'Approvals', exact: true }).first().click()
    await admin.waitForSelector('text=incident #', { timeout: 15000 })
    await admin.waitForTimeout(800)
    await admin.screenshot({ path: out('r2-soar-approvals-pending.png'), fullPage: true })
    console.log('ok   r2-soar-approvals-pending.png (pending)')
    await admin.getByPlaceholder('reason (required)').first().fill('approving (four-eyes demonstration)')
    await admin.getByRole('button', { name: 'Approve', exact: true }).first().click()
    await admin.waitForSelector('text=four-eyes', { timeout: 10000 })
    await admin.waitForTimeout(600)
    await admin.screenshot({ path: out('r2-soar-approvals.png'), fullPage: true })
    console.log('ok   r2-soar-approvals.png (pending + four-eyes refusal)')
  } catch (e) {
    console.log('FAIL four-eyes capture:', e.message, '(is a pending approval seeded?)')
  }

  console.log('done ->', env.OUT)
} finally {
  await browser.close()
}
