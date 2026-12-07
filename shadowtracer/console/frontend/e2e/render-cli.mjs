// Render CLI output text files to clean monospace PNGs (output only, no prompt/username).
// usage: DIR=../../docs/report/r2/cli node e2e/render-cli.mjs file1.txt=Title1 file2.json=Title2 ...
import { chromium } from '@playwright/test'
import { readFileSync } from 'node:fs'

const dir = process.env.DIR
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')

const browser = await chromium.launch()
const page = await (await browser.newContext({ deviceScaleFactor: 2 })).newPage()
for (const arg of process.argv.slice(2)) {
  const [file, title] = arg.split('=')
  const text = readFileSync(`${dir}/${file}`, 'utf8').replace(/\s+$/, '')
  const html = `<!doctype html><meta charset=utf8><body style="margin:0;background:#1e1e2e;">
    <div style="font-family:ui-monospace,Menlo,Consolas,monospace;font-size:15px;line-height:1.5;
      color:#e6e6ef;padding:22px 26px;white-space:pre;display:inline-block;min-width:680px;">
      <div style="color:#8a8aa0;font-family:system-ui,sans-serif;font-size:12px;margin-bottom:12px;
        border-bottom:1px solid #35354a;padding-bottom:8px;">${esc(title || file)}</div>${esc(text)}</div>`
  await page.setContent(html)
  const el = await page.locator('div').first()
  const name = file.replace(/\.(txt|json)$/, '') + '.png'
  await el.screenshot({ path: `${dir}/${name}` })
  console.log('rendered', name)
}
await browser.close()
