// Drives hart/live.html (as emitted by `guet dashboard html`) in headless Chrome with real `guet dashboard data` JSON.
// usage: NODE_PATH=... node test/dashboard.js <template.html> <data.json> <screenshots-dir>
const { chromium } = require('playwright');
const fs = require('fs');
const [tplPath, dataPath, shots] = process.argv.slice(2);
const tpl = fs.readFileSync(tplPath, 'utf8');
const data = JSON.parse(fs.readFileSync(dataPath, 'utf8'));
const exe = ['/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/opt/google/chrome/chrome'].find(p => fs.existsSync(p));
if (!exe) { console.log('SKIP (no Chrome/Chromium found)'); process.exit(0); }
let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.log('FAIL: ' + m); } };
(async () => {
  const b = await chromium.launch({ executablePath: exe, args: ['--no-sandbox'] });
  async function open(d, scheme, w) {
    const ctx = await b.newContext({ colorScheme: scheme || 'light', viewport: { width: w || 1280, height: 900 } });
    if (!d.demo && !d.stale_clock) await ctx.clock.setFixedTime(new Date((d.generated_at + 3600) * 1000));
    const p = await ctx.newPage();
    p.errors = []; p.reqs = []; p.dialogs = 0;
    p.on('pageerror', e => p.errors.push(String(e)));
    p.on('console', m => { if (m.type() === 'error') p.errors.push(m.text()); });
    p.on('request', r => p.reqs.push(r.url()));
    p.on('dialog', async d => { p.dialogs++; await d.dismiss(); });
    const inj = '<script>window.HART_DATA=' + JSON.stringify(d).replace(/</g, '\\u003c') + '</script>';
    await p.setContent(tpl.replace('<head>', '<head>' + inj));
    return p;
  }
  const txt = async (p, sel) => (await p.locator(sel).first().textContent()).trim();
  const rows = p => p.locator('tr.row').count();

  // ---- default view: open findings, KPIs from the data
  let p = await open(data);
  const k = data.kpis;
  const tiles = await p.locator('#kpis .kpi b').allTextContents();
  ok(tiles.slice(0, 6).join(',') === [k.open, k.breached, k.due_soon, k.acked, k.accepted, k.fixed_30d].join(','), 'KPI tiles ' + tiles + ' vs ' + JSON.stringify(k));
  ok(tiles[6] === String(k.pending_rules), 'rules-needed tile');
  const openF = data.findings.filter(f => ['open', 'acked', 'expired'].includes(f.status));
  ok(await rows(p) === openF.length, 'default shows only open findings: ' + await rows(p) + ' vs ' + openF.length);
  ok((await txt(p, '#count')) === `${openF.length} of ${data.findings.length} findings`, 'count text');
  ok((await txt(p, '#title')) === data.title, 'title');
  ok(!(await p.locator('#stale').isVisible()), 'fresh data must not show the stale banner');
  ok(await p.locator('#demo').isHidden(), 'demo pill hidden for real data');
  // most urgent first: the breached ones before the others
  const first = await p.locator('tr.row').first().getAttribute('data-id');
  const wantFirst = openF.slice().sort((a, b) => a.due - b.due)[0];
  ok(first === `${wantFirst.repo}|${wantFirst.cve}`, 'sorted by due: ' + first);
  ok((await p.locator('tr.row .due.late').count()) === openF.filter(f => f.breached).length, 'overdue cells');
  ok((await p.locator('tr.row').first().textContent()).includes('d overdue'), 'overdue wording');
  // tier chips: KEV, severity, verify
  const chips = (await p.locator('tr.row td:first-child .chip').allTextContents());
  ok(chips.includes('KEV') && chips.includes('verify') && chips.includes('high'), 'tier chips ' + chips);
  await p.screenshot({ path: shots + '/light-open.png', fullPage: true });

  // ---- filters
  await p.click('#seg button[data-s=breached]');
  ok(await rows(p) === openF.filter(f => f.breached).length, 'breached filter');
  await p.click('#seg button[data-s=fixed]');
  ok(await rows(p) === data.findings.filter(f => f.status === 'fixed').length, 'fixed filter');
  ok((await p.locator('tr.row .chip.c-ok').count()) >= 1, 'fixed chip');
  const nAcc = data.findings.filter(f => f.status === 'accepted').length;
  // the Open view hides accepted findings: it must say so, and offer a way to see them
  await p.click('#seg button[data-s=open]');
  ok(nAcc === 0 ? await p.locator('#hid').isHidden() : (await p.locator('#hid').isVisible() && (await txt(p, '#hid')).startsWith(nAcc + ' accepted finding')), 'hidden-accepted hint on the open view');
  if (nAcc) { await p.click('#hid button'); ok(await rows(p) === nAcc, 'the hint button shows the accepted findings'); ok(await p.locator('#hid').isHidden(), 'no hint outside the open view'); }
  await p.click('#seg button[data-s=accepted]');
  ok(await rows(p) === data.findings.filter(f => f.status === 'accepted').length, 'accepted filter');
  ok((await txt(p, 'tr.row .due')).startsWith('until '), 'accepted shows its expiry');
  await p.click('#seg button[data-s=all]');
  ok(await rows(p) === data.findings.length, 'all filter');
  await p.click('#seg button[data-s=open]');
  const team = data.teams[0].team;
  await p.click(`.teams button[data-t="${team}"]`);
  ok(await rows(p) === openF.filter(f => f.team === team).length, 'team click filters');
  ok((await p.inputValue('#team')) === team, 'team select follows');
  await p.selectOption('#team', '');
  await p.fill('#q', 'legacy');
  ok(await rows(p) === openF.filter(f => (f.repo + f.cve + f.title + f.owner + f.team).toLowerCase().includes('legacy')).length, 'search');
  await p.fill('#q', 'zzzz-no-match');
  ok(await rows(p) === 0 && await p.locator('#empty').isVisible(), 'empty filter state');
  ok((await txt(p, '#empty')).includes('No finding matches'), 'empty filter wording');
  await p.fill('#q', '');
  await p.selectOption('#sort', 'age');
  const oldest = openF.slice().sort((a, b) => a.first_seen - b.first_seen)[0];
  ok((await p.locator('tr.row').first().getAttribute('data-id')) === `${oldest.repo}|${oldest.cve}`, 'sort by age');
  // KPI tile acts as a filter
  await p.click('#kpis .kpi[data-s=breached]');
  ok((await p.locator('#kpis .kpi[data-s=breached]').getAttribute('aria-pressed')) === 'true', 'kpi pressed state');
  await p.click('#kpis .kpi[data-s=open]');

  // ---- details: reason and decision
  await p.click('#seg button[data-s=all]');
  const acked = data.findings.find(f => f.status === 'acked');
  await p.click(`tr.row[data-id="${acked.repo}|${acked.cve}"]`);
  const det = await p.locator('tr.det').first().textContent();
  ok(det.includes(acked.why) && det.includes(acked.by) && det.includes(acked.note), 'detail row: ' + det);
  await p.click(`tr.row[data-id="${acked.repo}|${acked.cve}"]`);
  ok(await p.locator('tr.det').count() === 0, 'detail collapses');

  // ---- trend, teams, activity
  ok((await p.locator('#trend svg').count()) === 1 && (await p.locator('#trend svg').getAttribute('aria-label')).includes('latest ' + data.trend[data.trend.length - 1].open), 'trend svg + accessible label');
  ok((await p.locator('#teams li').count()) === data.teams.length, 'team rows');
  ok((await p.locator('#act li').count()) === data.activity.length, 'activity rows');

  // ---- live repaint (hart:data) and staleness
  const more = JSON.parse(JSON.stringify(data));
  more.findings.push({ ...more.findings[0], repo: 'brand-new', cve: 'CVE-2099-0001', status: 'open' });
  more.kpis.open += 1;
  await p.click('#seg button[data-s=open]');
  const before = await rows(p);
  await p.evaluate(d => dispatchEvent(new CustomEvent('hart:data', { detail: d })), more);
  ok(await rows(p) === before + 1, 'hart:data event repaints the table');
  ok((await p.locator('#kpis .kpi b').first().textContent()) === String(k.open + 1), 'hart:data repaints the KPIs');
  const old = JSON.parse(JSON.stringify(data)); old.generated_at -= 3 * 86400;
  await p.evaluate(d => dispatchEvent(new CustomEvent('hart:data', { detail: d })), old);
  ok(await p.locator('#stale').isVisible() && (await txt(p, '#stale')).includes('may be failing'), 'stale data must raise the banner');
  ok(p.errors.length === 0, 'console/page errors: ' + p.errors.join(' | '));
  ok(p.reqs.every(u => u.startsWith('about:') || u.startsWith('data:')), 'page made network requests: ' + p.reqs.filter(u => !u.startsWith('about:') && !u.startsWith('data:')).join(', '));
  await p.context().close();

  // ---- dark mode, narrow screen, demo flag
  const demo = JSON.parse(JSON.stringify(data)); demo.demo = true; demo.generated_at -= 90 * 86400;
  p = await open(demo, 'dark', 390);
  ok(await p.locator('#demo').isVisible(), 'demo pill');
  ok(!(await p.locator('#stale').isVisible()), 'demo data is never "stale"');
  const bg = await p.evaluate(() => getComputedStyle(document.body).backgroundColor);
  ok(bg === 'rgb(17, 22, 20)', 'dark background ' + bg);
  const sw = await p.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
  ok(sw[0] <= sw[1] + 1, 'no horizontal overflow at 390px: ' + sw);
  const vw = 390, inView = async loc => { const n = await loc.count(); for (let i = 0; i < n; i++) { const r = await loc.nth(i).boundingBox(); if (!r || r.x < -1 || r.x + r.width > vw + 1) return false; } return n > 0; };
  ok(await inView(p.locator('#seg button')), 'every status filter button must fit inside a 390px screen');
  ok(await inView(p.locator('tr.row .due')), 'the Due cell of every finding must be visible without scrolling on a phone');
  ok(await inView(p.locator('tr.row td:first-child .chip')) && await inView(p.locator('tr.row td:nth-child(3) .chip')), 'tier and verdict chips visible on a phone');
  ok(await inView(p.locator('tr.row td.f b')), 'finding name visible on a phone');
  ok(await p.locator('#rows td.hide-sm').first().isHidden(), 'owner/age hidden on a phone');
  const cv = await p.locator('tr.row .cve').first().boundingBox(), lh = await p.evaluate(() => parseFloat(getComputedStyle(document.querySelector('.cve')).lineHeight) || 20);
  ok(cv.height < lh * 1.6, 'CVE id must not wrap across lines on a phone (height ' + cv.height + ')');
  await p.screenshot({ path: shots + '/dark-mobile.png', fullPage: true });
  ok(p.errors.length === 0, 'dark errors: ' + p.errors.join('|'));
  await p.context().close();
  p = await open(data, 'dark', 1280);
  await p.screenshot({ path: shots + '/dark-open.png', fullPage: true });
  await p.context().close();

  // ---- hostile strings are text, never markup
  const evil = JSON.parse(JSON.stringify(data));
  evil.title = '<img src=x onerror=alert(1)>';
  evil.findings[0].repo = '"><script>alert(2)</script>';
  evil.findings[0].title = '<svg onload=alert(3)>';
  evil.findings[0].owner = "'; alert(4); //";
  evil.activity[0].text = '<b onmouseover=alert(5)>x</b>';
  evil.teams[0].team = '<i>t</i>';
  p = await open(evil);
  await p.click('#seg button[data-s=all]');
  await p.waitForTimeout(100);
  ok(p.dialogs === 0, 'script executed from data');
  ok((await p.locator('#title').textContent()) === evil.title, 'title shown as text');
  ok((await p.locator('tr.row').first().textContent()).includes('<script>alert(2)</script>') || (await p.locator('tbody').textContent()).includes('<script>alert(2)</script>'), 'hostile repo shown as text');
  ok((await p.locator('#rows img, #rows svg, #rows script, #act b, #teams li > i').count()) === 0, 'no injected elements');
  ok((await p.locator('#teams button').first().textContent()) === evil.teams[0].team, 'hostile team name shown as text');
  await p.context().close();

  // ---- empty ledger and missing data
  // severity filter: options are the Tier column's groups with counts that respect the other filters; moderate reads as medium; kept in the url
  const sD = JSON.parse(JSON.stringify(data));
  const sv = ['critical', 'critical', 'high', 'moderate', 'low', 'high'];
  sD.findings.forEach((f, i) => { f.status = 'open'; f.verdict = i === 5 ? 'LIKELY' : 'AFFECTED'; f.kev = i === 0; f.severity = sv[i % sv.length]; f.team = i % 2 ? sD.teams[0].team : sD.teams[1].team; });
  p = await open(sD);
  const opts = async () => p.locator('#sev option').evaluateAll(os => os.map(o => o.textContent + (o.disabled ? ' [off]' : '')));
  let ot = await opts();
  ok(ot[0] === 'All severities (' + sD.findings.length + ')', 'first option counts everything: ' + JSON.stringify(ot));
  ok(ot.some(t => t.startsWith('KEV (1)')) && ot.some(t => t.startsWith('Medium (')) && !ot.some(t => /moderate/i.test(t)), 'KEV once, moderate shown as Medium: ' + JSON.stringify(ot));
  ok(ot.some(t => t.startsWith('Unverified (LIKELY) (1)')), 'LIKELY findings are their own group');
  await p.locator('#sev').selectOption('high');
  const hi = await p.locator('#rows tr.row').count();
  const exp = sD.findings.filter(f => !f.kev && f.verdict !== 'LIKELY' && f.severity === 'high').length;
  ok(hi === exp && hi > 0, 'high filter shows only high (not KEV, not unverified): ' + hi + ' vs ' + exp);
  ok((await p.locator('#rows .chip').allInnerTexts()).filter(t => /^(critical|medium|low|KEV|verify)$/.test(t)).length === 0, 'no other tier is listed');
  ok((await p.evaluate(() => location.hash)).includes('&v=high'), 'the choice is in the url');
  await p.locator('#team').selectOption(sD.teams[0].team);
  ot = await opts();
  ok(ot[0].startsWith('All severities (') && ot[0] !== 'All severities (' + sD.findings.length + ')', 'counts follow the team filter: ' + ot[0]);
  await p.context().close();
  {
    const c2 = await b.newContext({ viewport: { width: 1280, height: 900 } }); const p2 = await c2.newPage();
    await p2.goto('about:blank#s=open&t=&q=&o=due&v=critical');
    await p2.setContent(tpl.replace('<head>', '<head><script>window.HART_DATA=' + JSON.stringify(sD).replace(/</g, '\\u003c') + '</script>'));
    ok((await p2.locator('#sev').inputValue()) === 'critical', 'a shared link with v=critical opens filtered: ' + (await p2.locator('#sev').inputValue()));
    await c2.close();
  }
  // ticket links: chips, tracked/untracked badge, related tickets in the copied trace; unsafe urls are text, not links
  const lD = JSON.parse(JSON.stringify(data));
  lD.links_at = lD.generated_at - 600; lD.links_src = ['gitlab acme', 'redmine'];
  const open1 = lD.findings.filter(f => f.status !== 'fixed');
  const g0 = open1[0], g1 = open1[1];
  g0.trace = '# ' + g0.cve + ': t\n\n## Evidence\n- x\n\n## Task\nfix it\n';
  g0.links = [{ kind: 'issue', ref: '#412', title: 'Upgrade PHP <b>now</b>', state: 'open', url: 'https://git.example.org/acme/legacy/-/issues/412', project: 'acme/legacy', same_repo: true },
    { kind: 'mr', ref: '!88', title: 'php bump', state: 'merged', url: 'javascript:alert(1)', project: 'acme/legacy', same_repo: true },
    { kind: 'redmine', ref: '#65001', title: 'Patch PHP', state: 'en cours', url: 'https://redmine.example.org/issues/65001', project: 'Platform', same_repo: false }];
  g1.links = [];
  p = await open(lD);
  await p.evaluate(() => { document.querySelector('[data-s="all"]').click(); });
  const rowTxt = await p.locator('tr.row', { hasText: g0.cve }).first().innerText();
  ok(rowTxt.includes('tracked') && rowTxt.includes('3'), 'row says tracked with the count: ' + rowTxt.replace(/\s+/g, ' ').slice(0, 160));
  ok((await p.locator('tr.row', { hasText: g1.cve }).first().innerText()).includes('untracked'), 'a finding no ticket mentions says untracked');
  await p.locator('tr.row', { hasText: g0.cve }).first().click();
  const tix = await p.locator('tr.det .tix').innerText();
  ok(tix.includes('GitLab issue #412') && tix.includes('GitLab MR !88') && tix.includes('Redmine #65001') && tix.includes('this repository'), 'tickets listed with source, number and own-project marker: ' + tix.replace(/\s+/g, ' ').slice(0, 220));
  const tl = await p.locator('tr.det .tix a').evaluateAll(as => as.map(a => a.href));
  ok(tl.length === 2 && tl.every(h => h.startsWith('https://')), 'only https ticket urls are links (the javascript: one is plain text): ' + JSON.stringify(tl));
  ok(await p.locator('tr.det .tix b').count() === 0, 'a ticket title is escaped, never HTML');
  await p.evaluate(() => { window.__copied = null; Object.defineProperty(navigator, 'clipboard', { value: { writeText: t => { window.__copied = t; return Promise.resolve(); } }, configurable: true }); });
  await p.locator('tr.det button[data-copy]').click();
  const cp = await p.evaluate(() => window.__copied);
  ok(cp.indexOf('## Related tickets') > 0 && cp.indexOf('## Related tickets') < cp.indexOf('## Task') && cp.includes('GitLab issue #412 (open, acme/legacy): Upgrade PHP <b>now</b>') && cp.includes('https://redmine.example.org/issues/65001'), 'the copied trace lists the tickets before the task: ' + cp.slice(0, 400));
  ok(!cp.includes('javascript:'), 'an unsafe ticket url is not put in the trace');
  await p.context().close();
  // suggested ticket for an untracked finding: quotes the CVE id, carries the evidence, copyable; tracked ones do not get it
  p = await open(lD);
  await p.evaluate(() => { document.querySelector('[data-s="all"]').click(); });
  await p.locator('tr.row', { hasText: g1.cve }).first().click();
  ok(await p.locator('tr.det button[data-copyticket]').count() === 1, 'an untracked finding offers a suggested ticket');
  const tk = await p.locator('tr.det details.tkt pre').first().textContent();
  ok(tk.includes('[' + g1.repo + '] Sécurité : ' + g1.cve) && tk.includes('Référence à conserver') && tk.split(g1.cve).length > 3, 'ticket title and body quote the CVE id: ' + tk.slice(0, 200));
  await p.evaluate(() => { window.__copied = null; Object.defineProperty(navigator, 'clipboard', { value: { writeText: t => { window.__copied = t; return Promise.resolve(); } }, configurable: true }); });
  await p.locator('tr.det button[data-copyticket]').click();
  ok((await p.evaluate(() => window.__copied)).startsWith('[' + g1.repo + '] Sécurité : ' + g1.cve), 'Copy ticket puts title then body on the clipboard');
  ok(await p.locator('tr.det b').count() === 0, 'ticket text is escaped');
  await p.locator('tr.row', { hasText: g1.cve }).first().click();
  await p.locator('tr.row', { hasText: g0.cve }).first().click();
  ok(await p.locator('tr.det button[data-copyticket]').count() === 0, 'a tracked finding gets no suggested ticket');
  await p.context().close();
  const nl = JSON.parse(JSON.stringify(data)); nl.findings.forEach(f => { f.links = []; });
  p = await open(nl);
  ok(!(await p.locator('#rows').innerText()).includes('untracked'), 'without a configured source nothing claims "untracked"');
  await p.context().close();
  // Documentation button: only when framed by a host; it asks the host for the "docs" action (the host decides what it opens)
  p = await open(data);
  ok(!(await p.locator('#docsbtn').isVisible()), 'no Documentation button when the page is not framed by a host');
  await p.context().close();
  {
    const dc = await b.newContext({ viewport: { width: 1280, height: 900 } }); const dp = await dc.newPage();
    const ddoc = tpl.replace('<head>', '<head><script>window.HART_DATA=' + JSON.stringify(data).replace(/</g, '\\u003c') + '</script>').replace(/&/g, '&amp;').replace(/"/g, '&quot;');
    await dp.setContent('<body><script>window.__msgs=[];addEventListener("message",e=>window.__msgs.push(e.data))</script><iframe id=f sandbox="allow-scripts" srcdoc="' + ddoc + '" style="width:1200px;height:800px"></iframe></body>');
    await dp.waitForTimeout(500);
    const dfr = dp.frameLocator('#f');
    ok(await dfr.locator('#docsbtn').isVisible(), 'framed: the Documentation button shows');
    await dfr.locator('#docsbtn').click();
    await dp.waitForTimeout(200);
    const dmsg = await dp.evaluate(() => window.__msgs);
    ok(dmsg.length === 1 && dmsg[0].type === 'ma:widget-action' && dmsg[0].name === 'docs', 'it posts the docs action: ' + JSON.stringify(dmsg));
    await dc.close();
  }
  // dependencies filter: production only hides findings whose only affected install is a dev dependency; counts follow the other filters
  const dD = JSON.parse(JSON.stringify(data));
  dD.findings.forEach((f, i) => { f.status = 'open'; f.dev_only = i % 3 === 0; f.severity = 'high'; f.kev = false; });
  const nDev = dD.findings.filter(f => f.dev_only).length, nAll = dD.findings.length;
  p = await open(dD);
  const dopts = async () => p.locator('#dep option').evaluateAll(os => os.map(o => o.textContent));
  let dt = await dopts();
  ok(dt[0] === 'All dependencies (' + nAll + ')' && dt[1] === 'Production only (' + (nAll - nDev) + ')' && dt[2] === 'Development only (' + nDev + ')', 'dependency options with counts: ' + JSON.stringify(dt));
  ok((await p.locator('#rows').innerText()).includes('dev only'), 'dev-only rows carry a "dev only" tag');
  await p.locator('#dep').selectOption('prod');
  ok(await p.locator('#rows tr.row').count() === nAll - nDev && !(await p.locator('#rows').innerText()).includes('dev only'), 'production only hides the dev-only findings');
  ok((await p.evaluate(() => location.hash)).includes('&d=prod'), 'the choice is in the url');
  await p.locator('#dep').selectOption('dev');
  ok(await p.locator('#rows tr.row').count() === nDev, 'development only shows just those');
  await p.locator('#dep').selectOption('');
  await p.locator('#sev').selectOption('high');
  dt = await dopts();
  const nHigh = dD.findings.filter(f => f.verdict !== 'LIKELY' && !f.kev).length;
  ok(nHigh < nAll && dt[0] === 'All dependencies (' + nHigh + ')', 'counts follow the severity filter (high tier only: ' + nHigh + ' of ' + nAll + '): ' + dt[0]);
  await p.context().close();
  {
    const c3 = await b.newContext({ viewport: { width: 1280, height: 900 } }); const p3 = await c3.newPage();
    await p3.goto('about:blank#s=open&t=&q=&o=due&v=&d=prod');
    await p3.setContent(tpl.replace('<head>', '<head><script>window.HART_DATA=' + JSON.stringify(dD).replace(/</g, '\\u003c') + '</script>'));
    ok((await p3.locator('#dep').inputValue()) === 'prod', 'a shared link with d=prod opens production only');
    await c3.close();
  }
  // package rules card: counts per severity, approve/undo behind a confirmation, nothing sent without it; read-only when not framed
  const kD = JSON.parse(JSON.stringify(data));
  kD.pkg_rules = [{ severity: 'critical', pending: 73, approved: 0 }, { severity: 'high', pending: 313, approved: 5 }, { severity: 'medium', pending: 279, approved: 0 }, { severity: 'low', pending: 0, approved: 0 }];
  kD.approvals = [{ ts: kD.generated_at - 7200, by: 'ana@example.org', action: 'approve', min_severity: 'critical', count: 73, ref: 0, cves: [] }];
  p = await open(kD);
  ok(await p.locator('#rulesec').isVisible(), 'package rules card visible');
  const sr = (await p.locator('#sevrows').innerText()).replace(/\s+/g, ' ');
  ok(sr.includes('critical 73 0') && sr.includes('high 313 5'), 'counts per severity: ' + sr);
  ok(await p.locator('[data-rule]').count() === 0, 'no approve buttons when the page is not framed by a host');
  ok((await p.locator('#ractions').innerText()).includes('guet rules approve-package'), 'unframed: how to approve on the host');
  ok((await p.locator('#rhist').innerText()).includes('ana@example.org approved 73 rules (critical and above)'), 'history lists who approved what');
  await p.context().close();
  {
    const hc = await b.newContext({ viewport: { width: 1280, height: 1100 } }); const hp = await hc.newPage();
    const doc = tpl.replace('<head>', '<head><script>window.HART_DATA=' + JSON.stringify(kD).replace(/</g, '\\u003c') + '</script>').replace(/&/g, '&amp;').replace(/"/g, '&quot;');
    await hp.setContent('<body><script>window.__msgs=[];addEventListener("message",e=>window.__msgs.push(e.data))</script><iframe id=f sandbox="allow-scripts" srcdoc="' + doc + '" style="width:1200px;height:1000px"></iframe></body>');
    await hp.waitForTimeout(600);
    const fr = hp.frameLocator('#f');
    const btns = await fr.locator('[data-rule]').allInnerTexts();
    ok(btns.includes('Approve critical (73)') && btns.includes('Approve high and above (386)') && btns.includes('Approve medium and above (665)') && btns.includes('Undo the last approval batch'), 'approve buttons accumulate pending counts: ' + JSON.stringify(btns));
    await fr.locator('[data-rule="approve:high"]').click();
    ok((await fr.locator('#rconfirm').innerText()).includes('Approve 386 package rule(s) at high and above'), 'a confirmation states what will happen');
    ok((await hp.evaluate(() => window.__msgs.length)) === 0, 'clicking Approve alone sends nothing');
    await fr.locator('[data-rule-no]').click();
    ok(!(await fr.locator('#rconfirm').isVisible()) && (await hp.evaluate(() => window.__msgs.length)) === 0, 'Cancel closes it and sends nothing');
    await fr.locator('[data-rule="approve:critical"]').click(); await fr.locator('[data-rule-ok]').click();
    await fr.locator('[data-rule="revoke:last"]').click(); await fr.locator('[data-rule-ok]').click();
    await hp.waitForTimeout(200);
    const m = await hp.evaluate(() => window.__msgs);
    ok(m.length === 2 && m[0].type === 'ma:widget-action' && m[0].name === 'rules' && m[0].value === 'approve:critical' && m[1].value === 'revoke:last', 'Confirm posts the action: ' + JSON.stringify(m));
    await hc.close();
  }
  // an approval that was undone no longer offers Undo
  const uD = JSON.parse(JSON.stringify(kD)); uD.approvals.push({ ts: kD.generated_at - 60, by: 'bob', action: 'revoke', min_severity: 'critical', count: 73, ref: kD.generated_at - 7200, cves: [] });
  {
    const hc = await b.newContext(); const hp = await hc.newPage();
    const doc = tpl.replace('<head>', '<head><script>window.HART_DATA=' + JSON.stringify(uD).replace(/</g, '\\u003c') + '</script>').replace(/&/g, '&amp;').replace(/"/g, '&quot;');
    await hp.setContent('<iframe id=f sandbox="allow-scripts" srcdoc="' + doc + '" style="width:1200px;height:900px"></iframe>'); await hp.waitForTimeout(500);
    ok(await hp.frameLocator('#f').locator('[data-rule="revoke:last"]').count() === 0, 'a batch already undone offers no Undo');
    await hc.close();
  }
  // repositories card: every repo (even with no findings), last scan + who, Scan button only when framed
  const rD = JSON.parse(JSON.stringify(data));
  rD.repos = [{ name: 'alpha', team: 'web', url: 'https://git.example.org/a', open: 2, last_ts: rD.generated_at - 7200, last_by: 'ana@example.org', last_trigger: 'manual' },
    { name: 'clean', team: '', url: 'javascript:alert(1)', open: 0, last_ts: 0, last_by: '', last_trigger: '' }];
  p = await open(rD);
  ok(await p.locator('#reposec').isVisible(), 'repositories card visible');
  const rt = await p.locator('#repos').innerText();
  ok(rt.includes('alpha') && rt.includes('3 h ago') && rt.includes('ana@example.org'), 'repo row shows last scan and who: ' + rt.replace(/\s+/g, ' '));
  ok(rt.includes('clean') && rt.includes('never'), 'a repository with no findings and no scan is listed as never scanned');
  ok(await p.locator('#repos a').count() === 1, 'only the https repo url becomes a link');
  ok(await p.locator('#repos button[data-scan]').count() === 0, 'no Scan buttons when the page is not framed');
  await p.context().close();
  const noRepos = JSON.parse(JSON.stringify(data)); delete noRepos.repos;
  p = await open(noRepos);
  ok(!(await p.locator('#reposec').isVisible()), 'no repositories card for data without repos (old state)');
  await p.context().close();
  // traces: repo link, CVE link, copy-to-clipboard, scan request to a host page; unsafe URLs never become links
  const tD = JSON.parse(JSON.stringify(data));
  const f0 = tD.findings.find(f => f.status !== 'fixed') || tD.findings[0];
  f0.repo_url = 'https://git.example.org/acme/' + f0.repo; f0.cve_url = 'https://nvd.nist.gov/vuln/detail/' + f0.cve;
  f0.trace = '# ' + f0.cve + ': ' + f0.title + '\n\n- Repository: ' + f0.repo + '\n  - Dockerfile:1  `FROM php:5.6`  <b>x</b>\n';
  const f1 = tD.findings.find(f => f !== f0 && f.status !== 'fixed');
  if (f1) { f1.repo_url = 'javascript:alert(1)'; f1.cve_url = 'http://insecure.example/x'; f1.trace = ''; }
  p = await open(tD);
  await p.evaluate(() => { window.__copied = null; Object.defineProperty(navigator, 'clipboard', { value: { writeText: t => { window.__copied = t; return Promise.resolve(); } }, configurable: true }); });
  await p.evaluate(() => { document.querySelector('[data-s="all"]').click(); });
  await p.locator('tr.row', { hasText: f0.cve }).first().click();
  const links = await p.locator('tr.det a.btn').evaluateAll(as => as.map(a => [a.textContent.trim(), a.href, a.target, a.rel]));
  ok(links.some(l => l[1] === f0.repo_url && l[0].startsWith('Open repository') && l[2] === '_blank' && /noopener/.test(l[3])), 'repo link opens in a new tab with noopener: ' + JSON.stringify(links));
  ok(links.some(l => l[1] === f0.cve_url), 'CVE link');
  ok(await p.locator('tr.det button[data-copy]').count() === 1, 'copy trace button');
  ok((await p.locator('tr.det details.trc pre').textContent()).includes('Dockerfile:1'), 'the trace is shown (in a collapsible block) before copying');
  await p.locator('tr.det button[data-copy]').click();
  ok(await p.evaluate(() => window.__copied) === f0.trace, 'the clipboard gets the exact trace');
  ok((await p.locator('tr.det button[data-copy]').innerText()).includes('Copied'), 'copy feedback');
  ok(await p.locator('tr.det details.trc pre b').count() === 0, 'trace text is escaped, never HTML');
  ok(await p.locator('tr.det button[data-scan]').count() === 0, 'no Scan button when the page is not framed by a host');
  ok(p.errors.length === 0, 'no console errors with traces: ' + p.errors.join('|'));
  if (f1) {
    await p.locator('tr.row', { hasText: f1.cve }).first().click();
    const all = await p.locator('tr.det a').evaluateAll(as => as.map(a => a.href));
    ok(!all.some(h => /^javascript:|^http:/.test(h)), 'javascript:/http: urls never become links: ' + JSON.stringify(all));
  }
  await p.context().close();
  // framed by a host: a Scan button that posts a widget action to the parent
  const hctx = await b.newContext({ viewport: { width: 1280, height: 900 } }); const hp = await hctx.newPage();
  const inj2 = '<script>window.HART_DATA=' + JSON.stringify(tD).replace(/</g, '\\u003c') + '</script>';
  const doc = tpl.replace('<head>', '<head>' + inj2).replace(/&/g, '&amp;').replace(/"/g, '&quot;');
  await hp.setContent('<body><script>window.__msgs=[];addEventListener("message",e=>window.__msgs.push(e.data))</script><iframe id=f sandbox="allow-scripts" srcdoc="' + doc + '" style="width:1200px;height:800px"></iframe></body>');
  await hp.waitForTimeout(600);
  const fr = hp.frameLocator('#f');
  await fr.locator('[data-s="all"]').click();
  await fr.locator('tr.row', { hasText: f0.cve }).first().click();
  await fr.locator('tr.det button[data-scan]').click();
  await hp.waitForTimeout(200);
  const msgs = await hp.evaluate(() => window.__msgs);
  ok(msgs.length === 1 && msgs[0].type === 'ma:widget-action' && msgs[0].name === 'scan' && msgs[0].value === f0.repo, 'framed: scan posts {ma:widget-action, scan, repo}: ' + JSON.stringify(msgs));
  await hctx.close();
  // decisions (acknowledge / accept risk / reopen) and tooltips: framed only, a form first, nothing sent until it is valid
  {
    const tFOpen = tD.findings.find(x => x.status === 'open'), tFAcc = tD.findings.find(x => x.status === 'accepted');
    const tup = await open(tD); await tup.locator('[data-s="all"]').first().click();
    await tup.locator('tr.row', { hasText: tFOpen.cve }).first().click();
    ok(await tup.locator('tr.det [data-dec-v]').count() === 0, 'decisions: no buttons when the page is not framed by a host');
    await tup.context().close();
    const tctx = await b.newContext({ viewport: { width: 1280, height: 1000 } }); const tp = await tctx.newPage();
    await tp.setContent('<body><script>window.__msgs=[];addEventListener("message",e=>window.__msgs.push(e.data))</script><iframe id=f sandbox="allow-scripts" srcdoc="' + doc + '" style="width:1200px;height:1000px"></iframe></body>');
    await tp.waitForTimeout(600);
    const tf = tp.frameLocator('#f'); const msgsOf = () => tp.evaluate(() => window.__msgs);
    await tf.locator('[data-s="all"]').first().click();
    await tf.locator('tr.row[data-id="' + tFOpen.repo + '|' + tFOpen.cve + '"]').click();
    ok(await tf.locator('tr.det [data-dec-v="ack"]').count() === 1 && await tf.locator('tr.det [data-dec-v="accept"]').count() === 1, 'decisions: open finding offers Acknowledge and Accept risk');
    ok(await tf.locator('tr.det [data-dec-v="reopen"]').count() === 0, 'decisions: nothing to reopen on an open finding');
    // accept: the reason is required, the date is bounded, and the page sends one encoded request
    await tf.locator('tr.det [data-dec-v="accept"]').click();
    await tf.locator('[data-dec-ok="accept"]').click(); await tp.waitForTimeout(150);
    ok(await tf.locator('[data-err]').first().isVisible() && (await msgsOf()).length === 0, 'decisions: accept without a reason is refused locally, nothing sent');
    await tf.locator('[data-f="reason"]').fill('short'); await tf.locator('[data-dec-ok="accept"]').click();
    ok((await msgsOf()).length === 0, 'decisions: a 5-character reason is refused');
    await tf.locator('[data-f="reason"]').fill('Internal tool, no internet exposure; upgrade planned next sprint');
    if (await tf.locator('[data-f="sure"]').count()) { await tf.locator('[data-dec-ok="accept"]').click(); ok((await msgsOf()).length === 0, 'decisions: an exploitable finding also needs the confirmation tick'); await tf.locator('[data-f="sure"]').check(); }
    await tf.locator('[data-f="until"]').selectOption({ index: 1 });
    await tf.locator('[data-dec-ok="accept"]').click(); await tp.waitForTimeout(200);
    const tm = await msgsOf();
    const tdec = tm.length === 1 ? JSON.parse(Buffer.from(tm[0].value.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')) : null;
    ok(tm.length === 1 && tm[0].type === 'ma:widget-action' && tm[0].name === 'triage' && /^[A-Za-z0-9_-]+$/.test(tm[0].value), 'decisions: accept posts one triage action with a url-safe value: ' + JSON.stringify(tm).slice(0, 160));
    ok(tdec && tdec.a === 'accept' && tdec.r === tFOpen.repo && tdec.c === tFOpen.cve && /Internal tool/.test(tdec.x) && /^\d{4}-\d{2}-\d{2}$/.test(tdec.u), 'decisions: the payload carries repo, cve, reason and a date: ' + JSON.stringify(tdec));
    ok((await tf.locator('.dform').first().innerText()).includes('Requested'), 'decisions: the form says it was requested');
    // acknowledge: optional date and note
    await tf.locator('tr.det [data-dec-v="ack"]').click();
    await tf.locator('[data-f="eta"]').fill(new Date(Date.now() + 5 * 864e5).toISOString().slice(0, 10)); await tf.locator('[data-dec-ok="ack"]').click(); await tp.waitForTimeout(200);
    const tm2 = await msgsOf(); const tdec2 = tm2.length === 2 ? JSON.parse(Buffer.from(tm2[1].value.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')) : null;
    ok(tdec2 && tdec2.a === 'ack' && /^\d{4}-\d{2}-\d{2}$/.test(tdec2.e) && tdec2.u === '', 'decisions: ack sends an ETA and no expiry: ' + JSON.stringify(tdec2));
    // cancel sends nothing
    await tf.locator('tr.det [data-dec-v="accept"]').click(); await tf.locator('[data-dec-no]').click();
    ok((await msgsOf()).length === 2 && !(await tf.locator('.dform').first().isVisible()), 'decisions: cancel closes the form and sends nothing');
    // an accepted finding offers renew + reopen
    await tf.locator('tr.row[data-id="' + tFAcc.repo + '|' + tFAcc.cve + '"]').click();
    ok(await tf.locator('[data-dec-v="reopen"]').count() === 1 && /Renew/.test(await tf.locator('[data-dec-v="accept"]').last().innerText()), 'decisions: an accepted finding offers Renew and Reopen');
    await tf.locator('[data-dec-v="reopen"]').click(); await tf.locator('[data-dec-ok="reopen"]').click(); await tp.waitForTimeout(200);
    const tm3 = await msgsOf(); const tdec3 = tm3.length === 3 ? JSON.parse(Buffer.from(tm3[2].value.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')) : null;
    ok(tdec3 && tdec3.a === 'reopen' && tdec3.c === tFAcc.cve, 'decisions: reopen posts the action: ' + JSON.stringify(tdec3));
    // tooltips: every control, header and chip in the framed page has one (all rows open, a form open, the rules card shown)
    await tf.locator('[data-s="all"]').first().click();
    for (const c of await tf.locator('tr.row').all()) await c.click();
    await tf.locator('[data-dec-v="accept"]').first().click();
    const missing = await tf.locator('body').evaluate(() => Array.from(document.querySelectorAll('button,select,input,textarea,th,.chip,summary,a.btn,.kpi')).filter(e => !e.getAttribute('title') && (e.tagName !== 'TH' || e.textContent.trim()) && !(e.closest('[hidden]'))).map(e => e.tagName + ':' + (e.id || e.className || '') + ':' + (e.textContent || '').trim().slice(0, 30)));
    ok(missing.length === 0, 'tooltips: every control, header and chip has a title; missing: ' + JSON.stringify(missing.slice(0, 12)));
    await tctx.close();
  }
  const emptyD = JSON.parse(JSON.stringify(data)); emptyD.findings = []; emptyD.teams = []; emptyD.activity = []; emptyD.trend = []; emptyD.kpis = { ...k, open: 0, breached: 0, due_soon: 0, acked: 0, accepted: 0, fixed_30d: 0 };
  p = await open(emptyD);
  ok((await txt(p, '#empty')).includes('No findings recorded yet'), 'empty ledger message');
  ok((await txt(p, '#trend')).includes('second sweep'), 'trend placeholder');
  await p.context().close();
  const ctx = await b.newContext(); p = await ctx.newPage(); await p.setContent(tpl);
  ok((await txt(p, '#kpis')).includes('Waiting for the first sweep'), 'no data at all: waiting message');
  await ctx.close();
  await b.close();
  console.log(fails ? `dashboard page: ${fails} FAILED` : 'dashboard page: OK');
  process.exit(fails ? 1 : 0);
})().catch(e => { console.log('ERROR', e.message); process.exit(1); });
