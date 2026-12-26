import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { chromium } from 'playwright';
import { createInbox } from '../src/inbox.mjs';
import { messages } from '../demo/messages.mjs';
import { startOidcDev } from './oidc-dev.mjs';

// Fictional fixtures only; browser tests exercise the real authenticated handler.
const mailData = new Map([
  ['index', messages.map((message) => ({ ...message, attachments: message.attachments.length }))],
  ...messages.map((message) => ['msg/' + message.id, structuredClone(message)]),
]);
let storageRevision = 0;
const mailVersions = new Map([...mailData.keys()].map((key) => [key, String(++storageRevision)]));
// The mail provider is mocked: a send from these checks never leaves this process.
const sends = [];
// The origin of the separate any-inbox reader page, set once its server listens.
let readerOrigin = '';
const inbox = createInbox({
  fetch: async (url, init) => { sends.push({ url, key: init.headers.Authorization, ...JSON.parse(init.body) }); return Response.json({ id: 'fictional-provider-id' }); },
  setting: (key) => ({ MAIL_PASSWORD: 'browser-test-password', MAIL_HOOK_SECRET: 'browser-test-hook', MAIL_DOMAIN: 'example.com', MAIL_LABEL: 'Example Mail',
    MAIL_SEND_FROM: 'Morgan <hello@example.com>', MAIL_READER_ORIGINS: readerOrigin })[key] || '',
  store: () => ({
    get: async (key) => structuredClone(mailData.get(key)),
    getWithMetadata: async (key) => mailData.has(key) ? { data: structuredClone(mailData.get(key)), etag: mailVersions.get(key) } : null,
    setJSON: async (key, value, options = {}) => {
      if ((options.onlyIfNew && mailData.has(key)) || (options.onlyIfMatch && mailVersions.get(key) !== options.onlyIfMatch)) return { modified: false };
      const etag = String(++storageRevision);
      mailData.set(key, structuredClone(value));
      mailVersions.set(key, etag);
      return { modified: true, etag };
    },
    delete: async (key) => { mailData.delete(key); mailVersions.delete(key); },
  }),
});

const publicRoot = new URL('../public/', import.meta.url);
const files = new Map([
  ['/', ['index.html', 'text/html']],
  // No rule in netlify.toml names /index, so it is served bare, as another host or an unlisted path would be.
  ['/index', ['index.html', 'text/html']],
  ['/assets/inbox.css', ['assets/inbox.css', 'text/css']],
  ['/assets/inbox.js', ['assets/inbox.js', 'text/javascript']],
]);
// The demo is served with the headers netlify.toml gives it, as Netlify would.
const demoHeaders = Object.fromEntries((await readFile(new URL('../netlify.toml', import.meta.url), 'utf8')).split('[[headers]]').slice(1)
  .map((block) => [/for = "([^"]+)"/.exec(block)[1], Object.fromEntries([...block.matchAll(/^ +([A-Za-z-]+) = "([^"]*)"$/gm)].map((m) => m.slice(1)))]));
const server = createServer(async (req, res) => {
  if (req.url.startsWith('/mail')) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = chunks.length ? Buffer.concat(chunks) : undefined;
    const response = await inbox(new Request('http://localhost' + req.url, { method: req.method, headers: req.headers, ...(body ? { body } : {}) }));
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
    return;
  }
  const file = files.get(req.url);
  if (!file) { res.writeHead(404).end(); return; }
  res.writeHead(200, { 'Content-Type': file[1], ...demoHeaders[req.url.startsWith('/assets/') ? '/assets/*' : req.url] });
  res.end(await readFile(new URL(file[0], publicRoot)));
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}/`;
const browser = await chromium.launch({ headless: true, ...(process.env.PLAYWRIGHT_CHANNEL ? { channel: process.env.PLAYWRIGHT_CHANNEL } : {}) });
try {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, colorScheme: 'light', timezoneId: 'America/Tijuana' });
  const outbound = [];
  await context.route('**/*', (route) => {
    if (!route.request().url().startsWith(url)) { outbound.push(route.request().url()); return route.abort(); }
    return route.continue();
  });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  // Trusted Types: no HTML sink takes a string, and no second policy can be made.
  const sink = () => { try { document.createElement('div').innerHTML = '<b>x</b>'; return 'assigned'; } catch (error) { return error.name; } };
  const policy = (name) => { try { trustedTypes.createPolicy(name, { createHTML: (s) => s }); return 'created'; } catch (error) { return error.name; } };
  await page.goto(url);
  await page.getByText('Fictional messages for this public demo.', { exact: false }).waitFor();
  await page.frameLocator('iframe').getByRole('heading', { name: 'Your new inbox is ready.' }).waitFor();
  assert.deepEqual([await page.evaluate(sink), await page.evaluate(policy, 'other')], ['TypeError', 'TypeError'], 'the demo enforces Trusted Types');
  // Without the host's headers the page's own policy still applies.
  const bare = await context.newPage();
  bare.on('pageerror', (e) => errors.push(e.message));
  await bare.goto(url + 'index');
  await bare.frameLocator('iframe').getByRole('heading', { name: 'Your new inbox is ready.' }).waitFor();
  assert.equal(await bare.evaluate(() => fetch('/assets/inbox.css').then(() => 'loaded', (error) => error.name)), 'TypeError', 'the bare demo makes no connections');
  assert.deepEqual([await bare.evaluate(sink), await bare.evaluate(policy, 'other')], ['TypeError', 'TypeError'], 'the bare demo enforces Trusted Types');
  await bare.close();
  assert.ok(!(await page.locator('.list').innerText()).includes('[object Object]'));
  assert.ok((await page.locator('.tools label').boundingBox()).height < 30, 'with a mouse, the attachment filter keeps its size');
  // Only DMARC ties a pass to the From domain; SPF and DKIM can pass for any domain the sender controls.
  assert.deepEqual(await page.locator('.reader .badge.good').allInnerTexts(), ['DMARC pass']);
  assert.equal(await page.locator('.reader').getByText('reported, unsigned').count(), 0, 'a signed delivery has no unsigned label');
  // Above the badges, one line in plain words says what the checks show, and no more, and what to do. It is read first.
  // A pass names the domain it vouches for: the parsed From address's own, never text from a display name.
  const verdicts = {
    passed: (domain) => `Sender check passed: this message came from ${domain}. That alone does not mean the sender can be trusted.`,
    failed: 'Sender check failed: this message may not be from who it says. Do not open its links or attachments or reply until you have checked with the sender another way.',
    unconfirmed: 'Sender not confirmed: the checks do not show that this message came from the domain in its From address. Be careful with its links and attachments.',
  };
  const verdictShown = async (verdict) => {
    await page.locator('.reader').getByText(verdict, { exact: true }).waitFor();
    const text = await page.locator('.reader').innerText();
    return text.indexOf(verdict) < text.indexOf('SPF ') && (await page.locator('.reader .verdict').count()) === 1 && !/Sender check passed: this message came from the domain/.test(text);
  };
  // Mail can put any text in a display name, subject or file name, and draw anything only inside its frame. The real line is
  // boxed, with an icon that a screen reader skips; each outcome has its own icon and border, not only its own colour.
  const looks = {};
  const verdictLook = async (outcome) => { looks[outcome] = await page.locator('.reader .verdict').evaluate((line) => {
    const style = getComputedStyle(line), icon = line.querySelector(':scope > svg');
    return { boxed: parseFloat(style.borderTopWidth) >= 2 && style.borderTopStyle !== 'none' && parseFloat(style.paddingLeft) >= 6,
      icon: !!icon && icon.getAttribute('aria-hidden') === 'true' && icon.getBoundingClientRect().width >= 16, outside: !line.closest('iframe'),
      border: style.borderTopStyle + ' ' + style.borderTopWidth, shape: icon ? icon.innerHTML : '' };
  }); return looks[outcome]; };
  assert.ok(await verdictShown(verdicts.passed('example.org')), 'a signed DMARC pass');
  assert.deepEqual(await verdictLook('passed'), { ...looks.passed, boxed: true, icon: true, outside: true });
  assert.ok(!(await page.getByRole('button', { name: /Your new inbox is ready/ }).innerText()).includes('📎'));
  assert.ok((await page.getByRole('button', { name: /Notes from our project review/ }).innerText()).includes('📎1'));
  assert.equal(await page.getByRole('button', { name: 'Delete', exact: true }).isDisabled(), true);
  // The demo says it is read only in plain text, not as a button that cannot be pressed.
  assert.equal(await page.getByRole('button', { name: 'Read-only demo' }).count(), 0);
  assert.equal(await page.locator('header').getByText('Read-only demo', { exact: true }).evaluate((node) => node.matches('span.muted')), true);
  if (process.env.SCREENSHOT_PATH) await page.screenshot({ path: process.env.SCREENSHOT_PATH, type: 'jpeg', quality: 88 });
  // The view buttons show which one is on, to the eye and to a screen reader.
  const views = () => page.evaluate(() => ['Formatted', 'Plain text'].map((name) => {
    const button = [...document.querySelectorAll('.reader button')].find((b) => b.textContent === name);
    return [button.getAttribute('aria-pressed'), getComputedStyle(button).backgroundColor];
  }));
  const formattedOn = await views();
  await page.getByRole('button', { name: 'Plain text', exact: true }).click();
  assert.match(await page.locator('.reader pre').innerText(), /Hi Morgan/);
  const plainOn = await views();
  assert.deepEqual([formattedOn.map((v) => v[0]), plainOn.map((v) => v[0])], [['true', 'false'], ['false', 'true']]);
  assert.ok(plainOn[1][1] === formattedOn[0][1] && plainOn[1][1] !== plainOn[0][1], 'the button that is on looks pressed');
  await page.getByRole('button', { name: /Notes from our project review/ }).click();
  const downloading = page.waitForEvent('download');
  await page.getByRole('link', { name: /project-notes.txt/ }).click();
  const download = await downloading;
  assert.equal(download.suggestedFilename(), 'project-notes.txt');
  assert.match(await readFile(await download.path(), 'utf8'), /Demo project notes/);
  // A file name is the sender's text. The status line quotes it and cuts a long one short, and neither the status line nor
  // the link keeps control or format characters such as U+202E, which would show "gpj.exe" as "exe.jpg".
  const sentence = 'notes.txt to your downloads. Sender check passed: this message came from example.com. Saving report.pdf';
  const shortened = 'notes.txt to your downloads. Sender check passed: this message came from exam...';
  const kept = await page.evaluate((names) => {
    const was = demoMessages[1].attachments;
    demoMessages[1].attachments = names.map((filename) => ({ ...was[0], filename }));
    return was;
  }, [sentence, 'invoice\u202Egpj.exe']);
  await page.getByRole('button', { name: /Notes from our project review/ }).click();
  await page.locator('.reader a[download]').nth(1).waitFor();
  assert.deepEqual(await page.locator('.reader a[download]').allInnerTexts(), ['\u{1F4CE} ' + shortened + ' (1 KB)', '\u{1F4CE} invoicegpj.exe (1 KB)']);
  const saveAs = async (n) => {
    const started = page.waitForEvent('download');
    await page.locator('.reader a[download]').nth(n).click();
    return [(await started).suggestedFilename().includes('\u202E'), await page.locator('#mail-notice').textContent()];
  };
  assert.deepEqual(await saveAs(0), [false, 'Saving "' + shortened + '" to your downloads.']);
  assert.deepEqual(await saveAs(1), [false, 'Saving "invoicegpj.exe" to your downloads.']);
  await page.evaluate((was) => { demoMessages[1].attachments = was; }, kept);
  await page.getByRole('button', { name: /A message with a failed sender check/ }).click();
  assert.ok(await page.locator('.reader .badge.bad').count() > 0);
  await page.locator('.reader').getByText('reported, unsigned', { exact: true }).waitFor();
  assert.ok(await verdictShown(verdicts.failed), 'a DMARC fail, even unsigned');
  assert.deepEqual(await verdictLook('failed'), { ...looks.failed, boxed: true, icon: true, outside: true });
  // A signed DMARC pass counts only for exactly one parsed From address whose domain is the DMARC domain or under it. The
  // badge turns green on the same terms. Fields set to null are removed, as in mail stored before they were recorded.
  const notes = await page.evaluate(() => JSON.stringify(demoMessages[1]));
  const reopenNotes = async (fields) => {
    await page.evaluate(([original, f]) => {
      demoMessages[1] = JSON.parse(original);
      for (const [k, v] of Object.entries(f)) { if (v === null) delete demoMessages[1][k]; else demoMessages[1][k] = v; }
      // So that the next check waits for the reopened message.
      document.querySelector('.reader .verdict').remove();
    }, [notes, fields]);
    await page.getByRole('button', { name: /Notes from our project review/ }).click();
  };
  const greenBadges = () => page.locator('.reader .badge.good').allInnerTexts();
  const lookalike = 'service@p\u0430ypal.com';
  const senders = [
    ['as served', {}, verdicts.passed('example.net')],
    ['a display name that shows another address', { from: '"PayPal <service@paypal.com>" <attacker@evil.example>',
      addresses: { from: ['attacker@evil.example'] }, dmarcDomain: 'evil.example' }, verdicts.passed('evil.example')],
    ['two From addresses', { addresses: { from: ['service@paypal.com', 'attacker@evil.example'] }, dmarcDomain: 'paypal.com' }, verdicts.unconfirmed],
    ['a subdomain of the DMARC domain', { addresses: { from: ['sam@mail.example.net'] } }, verdicts.passed('mail.example.net')],
    ['a DMARC domain that is not the From domain', { addresses: { from: ['service@paypal.com'] }, dmarcDomain: 'evil.example' }, verdicts.unconfirmed],
    ['a From domain that is not a host name', { addresses: { from: ['service@paypal.com?.evil.example'] }, dmarcDomain: 'evil.example' }, verdicts.unconfirmed],
    ['a From domain with a character no host name has', { addresses: { from: ['service@paypal.com,x.evil.example'] }, dmarcDomain: 'evil.example' }, verdicts.unconfirmed],
    ['a look-alike domain, shown in ASCII', { from: 'PayPal <' + lookalike + '>', addresses: { from: [lookalike] }, dmarcDomain: 'p\u0430ypal.com' },
      verdicts.passed('xn--pypal-4ve.com')],
    ['mail stored without parsed addresses or a DMARC domain', { addresses: null, dmarcDomain: null }, verdicts.unconfirmed],
  ];
  for (const [name, fields, verdict] of senders) {
    await reopenNotes(fields);
    assert.ok(await verdictShown(verdict), name);
    assert.deepEqual(await greenBadges(), verdict === verdicts.unconfirmed ? [] : ['DMARC pass'], name + ': the badge agrees');
  }
  // Names lose control and format characters, as file names do. A name that shows an address other than the parsed From
  // address does not stand in for it: the parsed address comes first, and the line says so.
  const header = async (fields) => {
    await reopenNotes(fields);
    await page.locator('.reader .verdict').waitFor();
    return page.locator('.reader .meta > span').evaluateAll((spans) => spans.slice(0, 2).map((span) => span.textContent));
  };
  const flagged = (address, shown) => 'From: ' + address + ', with a name that shows another address: ' + shown;
  const names = [
    ['a plain name', {}, 'From: Sam <sam@example.net>'],
    ['a name that shows another address', { from: '"PayPal <service@paypal.com>" <attacker@evil.example>', addresses: { from: ['attacker@evil.example'] } },
      flagged('attacker@evil.example', '"PayPal <service@paypal.com>" <attacker@evil.example>')],
    ['a full-width at sign', { from: 'service\uFF20paypal.com <attacker@evil.example>', addresses: { from: ['attacker@evil.example'] } },
      flagged('attacker@evil.example', 'service\uFF20paypal.com <attacker@evil.example>')],
    ['a name that is the address itself', { from: '"Sam@Example.net" <sam@example.net>' }, 'From: "Sam@Example.net" <sam@example.net>'],
    ['control and format characters', { from: 'Sam\u202E\u2066 <sam@example.net>\u0007', to: 'Projects\u202E <projects@example.com>', recipients: [] },
      'From: Sam <sam@example.net>', 'To: Projects <projects@example.com>'],
    ['mail stored without parsed addresses', { from: 'PayPal <service@paypal.com>', addresses: null }, 'From: PayPal <service@paypal.com>'],
  ];
  for (const [name, fields, from, to = 'To: projects@example.com'] of names) assert.deepEqual(await header(fields), [from, to], name);
  // The list row shows the cleaned name too.
  await page.evaluate(() => { demoMessages[1].from = 'Sam\u202E <sam@example.net>'; });
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await page.getByRole('button', { name: /Notes from our project review/ }).getByText('Sam <sam@example.net>', { exact: false }).waitFor();
  assert.ok(!(await page.locator('.list').innerText()).includes('\u202E'));
  // A DMARC pass in an unsigned delivery could have been written by anyone holding the hook URL, so it is not green.
  await page.evaluate((original) => { demoMessages[1] = JSON.parse(original); delete demoMessages[1].auth.signed; }, notes);
  await page.getByRole('button', { name: /Notes from our project review/ }).click();
  await page.locator('.reader').getByText('reported, unsigned', { exact: true }).waitFor();
  assert.equal(await page.locator('.reader .badge.good').count(), 0);
  assert.ok(await verdictShown(verdicts.unconfirmed), 'an unsigned DMARC pass');
  assert.deepEqual(await verdictLook('unconfirmed'), { ...looks.unconfirmed, boxed: true, icon: true, outside: true });
  for (const part of ['border', 'shape']) assert.equal(new Set(Object.values(looks).map((look) => look[part])).size, 3, 'each outcome has its own ' + part);
  await page.evaluate(() => { demoMessages[0].html += '<img src="https://example.org/tracker.gif"><script>parent.__mailExecuted = true;</script>'; });
  await page.getByRole('button', { name: /Your new inbox is ready/ }).click();
  await page.frameLocator('iframe').getByRole('heading', { name: 'Your new inbox is ready.' }).waitFor();
  assert.equal(await page.evaluate(() => window.__mailExecuted), undefined);
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.locator('.list').isVisible(), false);
  await page.getByRole('button', { name: '← Inbox', exact: true }).click();
  assert.equal(await page.locator('.list').isVisible(), true);
  await page.getByRole('searchbox', { name: 'Search mail' }).fill('sam project');
  assert.equal(await page.locator('.message-list .item').count(), 1);
  await page.getByRole('searchbox', { name: 'Search mail' }).fill('no such message');
  await page.getByText('No messages match your search.').waitFor();
  await page.getByRole('searchbox', { name: 'Search mail' }).fill('');
  await page.getByRole('checkbox', { name: 'Has attachments' }).check();
  assert.equal(await page.locator('.message-list .item').count(), 1);
  await page.getByRole('checkbox', { name: 'Has attachments' }).uncheck();
  assert.equal(await page.locator('.message-list .item').count(), 3);
  await page.getByRole('button', { name: 'Compose', exact: true }).click();
  await page.getByRole('textbox', { name: 'To' }).fill('Sam <sam@example.net>');
  await page.getByRole('textbox', { name: 'Subject' }).fill('Hello');
  await page.getByRole('textbox', { name: 'Message' }).fill('A fictional draft.');
  await page.getByRole('button', { name: 'Review', exact: true }).click();
  await page.getByText('To: sam@example.net', { exact: true }).waitFor();
  await page.getByText('This is a demonstration: Send never sends anything.').waitFor();
  await page.getByRole('button', { name: 'Send', exact: true }).click();
  await page.getByText('Nothing was sent. This demonstration never sends mail.').waitFor();
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  assert.equal(await page.getByRole('textbox', { name: 'Message' }).inputValue(), 'A fictional draft.');
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  assert.deepEqual(outbound, [], 'mail HTML cannot load remote content');
  assert.deepEqual(errors, [], 'the demo has no browser errors');
  await page.close();

  // A phone starts on the message list, and a message opens only when it is tapped.
  const phone = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, colorScheme: 'light', timezoneId: 'America/Tijuana' });
  const small = await phone.newPage();
  small.on('pageerror', (e) => errors.push(e.message));
  await small.goto(url);
  await small.getByRole('heading', { name: 'Evolve Inbox · Demo (3)', exact: true }).waitFor();
  assert.deepEqual([await small.locator('.list').isVisible(), await small.locator('.reader').isVisible()], [true, false], 'a phone starts on the list');
  // On a touch screen the attachment filter's whole row is a target at least 44 px high (a desktop keeps its size, above).
  const filterRow = await small.locator('.tools label').boundingBox();
  assert.ok(filterRow.height >= 44 && filterRow.width >= 44, `the filter row is ${filterRow.width} by ${filterRow.height}`);
  await small.touchscreen.tap(filterRow.x + filterRow.width - 4, filterRow.y + filterRow.height - 2);
  assert.equal(await small.getByRole('checkbox', { name: 'Has attachments' }).isChecked(), true);
  await small.touchscreen.tap(filterRow.x + filterRow.width - 4, filterRow.y + 2);
  assert.equal(await small.getByRole('checkbox', { name: 'Has attachments' }).isChecked(), false);
  await small.getByRole('button', { name: /Notes from our project review/ }).tap();
  await small.locator('.reader').getByRole('heading', { name: 'Notes from our project review', exact: true }).waitFor();
  assert.equal(await small.locator('.list').isVisible(), false);
  // On a phone, a formatted message shows Plain text: one tap away, or two Tabs from the heading by keyboard.
  await small.getByRole('button', { name: '\u2190 Inbox', exact: true }).tap();
  await small.getByRole('button', { name: /Your new inbox is ready/ }).tap();
  await small.getByRole('button', { name: 'Plain text', exact: true }).tap();
  assert.match(await small.locator('.reader pre').innerText(), /Hi Morgan/);
  const active = () => small.evaluate(() => document.activeElement.textContent);
  await small.getByRole('button', { name: '\u2190 Inbox', exact: true }).tap();
  assert.match(await active(), /^Your new inbox is ready/);
  await small.keyboard.press('Enter');
  await small.frameLocator('iframe').getByRole('heading', { name: 'Your new inbox is ready.' }).waitFor();
  assert.deepEqual(await small.evaluate(() => [document.activeElement.tagName, document.activeElement.textContent]), ['H2', 'Your new inbox is ready'],
    'the Tabs start from the message heading');
  await small.keyboard.press('Tab');
  await small.keyboard.press('Tab');
  assert.equal(await active(), 'Plain text');
  await small.keyboard.press('Enter');
  assert.match(await small.locator('.reader pre').innerText(), /Hi Morgan/);
  await phone.close();

  // Keyboard only: opening a message moves focus to its heading, its attachment is the next Tab, and going back to the
  // list returns focus to that message.
  const kb = await context.newPage();
  kb.on('pageerror', (e) => errors.push(e.message));
  const focused = (p = kb) => p.evaluate(() => { const a = document.activeElement; return a === document.body ? 'nothing' : a.closest('.item') ? 'row ' + a.querySelector('strong').textContent : a.tagName + ' ' + a.textContent; });
  const pressUntil = async (key, want) => { for (let i = 0; i < 20 && await focused() !== want; i++) await kb.keyboard.press(key); assert.equal(await focused(), want); };
  await kb.goto(url);
  await kb.locator('.reader').getByRole('heading', { name: 'Your new inbox is ready', exact: true }).waitFor();
  assert.equal(await focused(), 'nothing', 'the demo shows its first message without taking focus');
  await pressUntil('Tab', 'row Notes from our project review');
  await kb.keyboard.press('Enter');
  await kb.locator('.reader').getByRole('heading', { name: 'Notes from our project review', exact: true }).waitFor();
  assert.equal(await focused(), 'H2 Notes from our project review', 'opening a message moves focus to its heading');
  assert.ok(await kb.evaluate(() => document.activeElement.matches(':focus-visible')), 'the heading shows the focus ring');
  await kb.keyboard.press('Tab');
  assert.equal(await focused(), 'A 📎 project-notes.txt (1 KB)', 'the attachment comes right after the message header');
  const saved = kb.waitForEvent('download');
  await kb.keyboard.press('Enter');
  assert.equal((await saved).suggestedFilename(), 'project-notes.txt');
  // The page says so too, in its status line, which a screen reader reads out when it changes.
  assert.deepEqual(await kb.locator('#mail-notice').evaluate((n) => [n.textContent, n.role, n.ariaLive, n.checkVisibility()]),
    ['Saving "project-notes.txt" to your downloads.', 'status', 'polite', true]);
  await pressUntil('Shift+Tab', 'BUTTON ← Inbox');
  await kb.keyboard.press('Enter');
  assert.equal(await focused(), 'row Notes from our project review', 'going back returns focus to the message that was open');
  // The row's focus ring shows on all four sides: no part of it falls outside what the list and the window show.
  const ring = await kb.evaluate(() => {
    const row = document.activeElement, style = getComputedStyle(row), box = row.getBoundingClientRect();
    const list = row.closest('.list'), frame = list.getBoundingClientRect(), out = parseFloat(style.outlineOffset) + parseFloat(style.outlineWidth);
    const left = Math.max(0, frame.left + list.clientLeft), top = Math.max(0, frame.top + list.clientTop);
    const right = Math.min(innerWidth, left + list.clientWidth), bottom = Math.min(innerHeight, top + list.clientHeight);
    return { shown: row.matches(':focus-visible') && style.outlineStyle === 'solid' && parseFloat(style.outlineWidth) >= 2,
      sides: [box.left - out >= left, box.top - out >= top, box.right + out <= right, box.bottom + out <= bottom] };
  });
  assert.deepEqual(ring, { shown: true, sides: [true, true, true, true] }, 'a focused row is outlined on all sides');
  // Redraws keep the place. In a list too long for the window, opening a message and going back leave it scrolled where
  // it was, and Refresh from the keyboard keeps both focus and scroll.
  await kb.setViewportSize({ width: 1280, height: 420 });
  const listScroll = () => kb.evaluate(() => document.querySelector('.list').scrollTop);
  await pressUntil('Tab', 'row A message with a failed sender check');
  const scrolled = await listScroll();
  assert.ok(scrolled > 0);
  await kb.keyboard.press('Enter');
  await kb.locator('.reader').getByRole('heading', { name: 'A message with a failed sender check', exact: true }).waitFor();
  assert.deepEqual([await focused(), await listScroll()], ['H2 A message with a failed sender check', scrolled], 'opening a message keeps the list scrolled');
  await pressUntil('Shift+Tab', 'BUTTON ← Inbox');
  await kb.keyboard.press('Enter');
  assert.deepEqual([await focused(), await listScroll()], ['row A message with a failed sender check', scrolled], 'going back keeps the list scrolled');
  await pressUntil('Shift+Tab', 'BUTTON Refresh');
  await kb.locator('.list').hover();
  await kb.mouse.wheel(0, 1000);
  await kb.waitForFunction(() => { const list = document.querySelector('.list'); return list.scrollTop > 0 && list.scrollTop >= list.scrollHeight - list.clientHeight - 1; });
  const bottom = await listScroll();
  await kb.keyboard.press('Enter');
  await kb.locator('.reader').getByRole('heading', { name: 'Your new inbox is ready', exact: true }).waitFor();
  assert.deepEqual([await focused(), await listScroll()], ['BUTTON Refresh', bottom], 'Refresh keeps focus and the list scrolled');
  // Cancel goes back to what started the draft: Reply on the message it answers, or Compose.
  await pressUntil('Tab', 'BUTTON Reply');
  await kb.keyboard.press('Enter');
  await kb.getByRole('heading', { name: 'Reply', exact: true }).waitFor();
  await kb.getByRole('button', { name: 'Cancel', exact: true }).focus();
  await kb.keyboard.press('Enter');
  await kb.locator('.reader').getByRole('heading', { name: 'Your new inbox is ready', exact: true }).waitFor();
  assert.equal(await focused(), 'BUTTON Reply', 'Cancel on a reply returns to Reply on its message');
  await pressUntil('Shift+Tab', 'BUTTON Compose');
  await kb.keyboard.press('Enter');
  await kb.getByRole('heading', { name: 'New message', exact: true }).waitFor();
  await kb.getByRole('button', { name: 'Cancel', exact: true }).focus();
  await kb.keyboard.press('Enter');
  assert.equal(await focused(), 'BUTTON Compose', 'Cancel on a new message returns to Compose');
  // A message without a subject reads "(no subject)" in the list and in its heading, so the focused heading has a name.
  await kb.evaluate(() => { demoMessages[2].subject = ''; });
  await pressUntil('Shift+Tab', 'BUTTON Refresh');
  await kb.keyboard.press('Enter');
  await pressUntil('Tab', 'row (no subject)');
  await kb.keyboard.press('Enter');
  await kb.locator('.reader').getByRole('heading', { name: '(no subject)', exact: true }).waitFor();
  assert.equal(await focused(), 'H2 (no subject)');
  // A reply to it says what it replies to.
  await pressUntil('Shift+Tab', 'BUTTON Reply');
  await kb.keyboard.press('Enter');
  await kb.getByText('Replying to: (no subject)', { exact: true }).waitFor();
  assert.equal(await kb.getByRole('textbox', { name: 'Subject' }).inputValue(), 'Re: (no subject)');
  // So does the review before sending.
  await kb.getByRole('button', { name: 'Review', exact: true }).focus();
  await kb.keyboard.press('Enter');
  await kb.getByText('In reply to: (no subject)', { exact: true }).waitFor();
  await kb.getByRole('button', { name: 'Edit', exact: true }).focus();
  await kb.keyboard.press('Enter');
  await kb.getByRole('button', { name: 'Cancel', exact: true }).focus();
  await kb.keyboard.press('Enter');
  await kb.locator('.reader').getByRole('heading', { name: '(no subject)', exact: true }).waitFor();
  // A subject of only spaces reads the same, in the list, the heading and a reply.
  await kb.evaluate(() => { demoMessages[2].subject = ' \t '; });
  await pressUntil('Shift+Tab', 'BUTTON Refresh');
  await kb.keyboard.press('Enter');
  await pressUntil('Tab', 'row (no subject)');
  await kb.keyboard.press('Enter');
  await kb.locator('.reader').getByRole('heading', { name: '(no subject)', exact: true }).waitFor();
  assert.equal(await focused(), 'H2 (no subject)');
  await pressUntil('Shift+Tab', 'BUTTON Reply');
  await kb.keyboard.press('Enter');
  await kb.getByText('Replying to: (no subject)', { exact: true }).waitFor();
  assert.equal(await kb.getByRole('textbox', { name: 'Subject' }).inputValue(), 'Re: (no subject)');
  await kb.getByRole('button', { name: 'Cancel', exact: true }).focus();
  await kb.keyboard.press('Enter');
  await kb.locator('.reader').getByRole('heading', { name: '(no subject)', exact: true }).waitFor();
  // The wide demo opens its first inbox message beside the Sent list too. Cancel on a reply to it reopens that inbox
  // message, wherever the list is.
  await pressUntil('Shift+Tab', 'BUTTON Sent');
  await kb.keyboard.press('Enter');
  await kb.getByText('Sent mail', { exact: true }).waitFor();
  await pressUntil('Shift+Tab', 'BUTTON Refresh');
  await kb.keyboard.press('Enter');
  await kb.locator('.reader').getByRole('heading', { name: 'Your new inbox is ready', exact: true }).waitFor();
  await pressUntil('Tab', 'BUTTON Reply');
  await kb.keyboard.press('Enter');
  await kb.getByRole('button', { name: 'Cancel', exact: true }).focus();
  await kb.keyboard.press('Enter');
  await kb.locator('.reader').getByRole('heading', { name: 'Your new inbox is ready', exact: true }).waitFor();
  assert.equal(await focused(), 'BUTTON Reply', 'Cancel reopens the inbox message beside the Sent list');
  await kb.close();

  const live = await context.newPage();
  live.on('pageerror', (error) => errors.push(error.message));
  await live.goto(url + 'mail');
  await live.getByRole('textbox', { name: 'Inbox password' }).fill('wrong-password');
  await live.getByRole('button', { name: 'Open inbox', exact: true }).click();
  await live.getByText('That password didn’t work.').waitFor();
  await live.getByRole('textbox', { name: 'Inbox password' }).fill('browser-test-password');
  await live.getByRole('button', { name: 'Open inbox', exact: true }).click();
  await live.getByRole('heading', { name: 'Example Mail inbox (3)', exact: true }).waitFor();
  await live.getByRole('button', { name: 'Setup status', exact: true }).click();
  await live.getByText('Storage is available and an independent webhook secret is configured.', { exact: false }).waitFor();
  await live.setViewportSize({ width: 1280, height: 800 });
  // The 30-second poll redraws the list; the caret stays where it was in the search box, and focus stays on a message.
  await live.getByRole('searchbox', { name: 'Search mail' }).focus();
  await live.keyboard.type('inbox');
  for (let i = 0; i < 3; i++) await live.keyboard.press('ArrowLeft');
  await live.evaluate(() => load());
  assert.deepEqual(await live.evaluate(() => [document.activeElement.ariaLabel, document.activeElement.value, document.activeElement.selectionStart]), ['Search mail', 'inbox', 2],
    'a poll keeps the caret in the search box');
  await live.keyboard.press('Control+A');
  await live.keyboard.press('Backspace');
  await live.keyboard.press('Tab');
  await live.keyboard.press('Tab');
  await live.evaluate(() => load());
  assert.equal(await focused(live), 'row Your new inbox is ready', 'a poll keeps focus on the message');
  // The kept scroll belongs to one list: switching to Sent starts that list at its top.
  await live.setViewportSize({ width: 1280, height: 200 });
  await live.locator('.list').hover();
  await live.mouse.wheel(0, 1000);
  await live.waitForFunction(() => document.querySelector('.list').scrollTop > 0);
  await live.getByRole('button', { name: 'Sent', exact: true }).focus();
  await live.keyboard.press('Enter');
  await live.getByText('Sent mail', { exact: true }).waitFor();
  assert.deepEqual([await focused(live), await live.evaluate(() => document.querySelector('.list').scrollTop)], ['BUTTON Inbox', 0], 'the Sent list opens at its top');
  await live.keyboard.press('Enter');
  await live.getByRole('checkbox', { name: 'Has attachments' }).waitFor();
  await live.setViewportSize({ width: 1280, height: 800 });

  // An attachment opened from its blob: URL would render in the inbox origin with the sender's content type,
  // so HTML or SVG could run script there. Attachments are always octet-stream, which is downloaded, not rendered.
  await live.evaluate(() => { const create = URL.createObjectURL; window.blobTypes = []; URL.createObjectURL = (blob) => { window.blobTypes.push(blob.type); return create(blob); }; });
  await live.getByRole('button', { name: /Notes from our project review/ }).click();
  await live.getByRole('link', { name: /project-notes.txt/ }).waitFor();
  assert.deepEqual(await live.evaluate(() => window.blobTypes), ['application/octet-stream']);
  const hostile = await live.evaluate(() => URL.createObjectURL(new Blob(['<script>document.title = "executed"</script>'], { type: 'application/octet-stream' })));
  const opened = await context.newPage();
  await opened.goto(hostile).catch(() => { /* Chromium starts a download instead of rendering it. */ });
  assert.notEqual(await opened.title(), 'executed', 'an attachment opened in a tab cannot run script in the inbox origin');
  await opened.close();
  // The reader's policy allows only its own script, so injected inline scripts do not run. Trusted Types already refuse
  // script text as a string, so the text goes in as a node.
  assert.equal(await live.evaluate(() => { const s = document.createElement('script'); s.append('window.injected = true'); document.body.append(s); return window.injected; }), undefined);
  // Trusted Types on /mail as well, and mail still renders in its frame.
  assert.deepEqual([await live.evaluate(sink), await live.evaluate(policy, 'other'), await live.evaluate(policy, 'mail-frame')], ['TypeError', 'TypeError', 'TypeError']);
  await live.getByRole('button', { name: /Your new inbox is ready/ }).click();
  await live.frameLocator('iframe').getByRole('heading', { name: 'Your new inbox is ready.' }).waitFor();
  assert.ok((await live.locator('iframe').getAttribute('srcdoc')).startsWith('<meta http-equiv="Content-Security-Policy" content="default-src &apos;none&apos;;'));
  await live.getByRole('button', { name: '← Inbox', exact: true }).click();

  // Force the first message response to arrive after the second selection.
  let resolveDelayed;
  const delayed = new Promise((resolve) => { resolveDelayed = resolve; });
  await live.route('**/mail/api/messages/demo-welcome-001', (route) => resolveDelayed(route), { times: 1 });
  await live.getByRole('button', { name: /Your new inbox is ready/ }).click();
  const delayedRoute = await delayed;
  await live.getByRole('button', { name: /Notes from our project review/ }).click();
  await live.locator('.reader').getByRole('heading', { name: 'Notes from our project review', exact: true }).waitFor();
  await delayedRoute.fulfill({ json: messages[0] });
  await live.getByRole('button', { name: '← Inbox', exact: true }).click();
  await live.getByRole('button', { name: 'Refresh', exact: true }).click();
  await live.getByRole('heading', { name: 'Example Mail inbox (3)', exact: true }).waitFor();
  assert.equal(await live.locator('.reader h2').count(), 0, 'late message responses do not reopen a closed reader');

  await live.route('**/mail/api/messages/demo-checks-003', (route) => route.fulfill({ status: 503, json: { error: 'Storage is temporarily unavailable.' } }), { times: 1 });
  await live.getByRole('button', { name: /A message with a failed sender check/ }).click();
  await live.getByText('Couldn’t open this message.', { exact: true }).waitFor();
  await live.getByText('Storage is temporarily unavailable.', { exact: true }).waitFor();
  await live.getByRole('button', { name: 'Try again', exact: true }).click();
  await live.locator('.reader').getByRole('heading', { name: 'A message with a failed sender check', exact: true }).waitFor();

  live.on('dialog', (dialog) => dialog.accept());
  await live.route('**/mail/api/messages/demo-checks-003', (route) => route.fulfill({ status: 503, json: { error: 'Delete failed; please retry.' } }), { times: 1 });
  await live.getByRole('button', { name: 'Delete', exact: true }).click();
  await live.getByText('Delete failed; please retry.', { exact: true }).waitFor();
  // A search hides "Notes from our project review", the next message in the whole inbox: focus goes to the row shown.
  await live.getByRole('searchbox', { name: 'Search mail' }).fill('hello@example.com');
  await live.getByRole('button', { name: 'Delete', exact: true }).click();
  await live.getByRole('heading', { name: 'Example Mail inbox (2)', exact: true }).waitFor();
  assert.equal(await focused(live), 'row Your new inbox is ready', 'after Delete, focus moves to the row that took its place in the list as shown');
  await live.getByRole('searchbox', { name: 'Search mail' }).fill('');
  // Cancel on a reply whose message loads late: another message opened meanwhile keeps focus.
  await live.getByRole('button', { name: /Your new inbox is ready/ }).click();
  await live.getByRole('button', { name: 'Reply', exact: true }).click();
  let releaseReopen;
  const reopen = new Promise((resolve) => { releaseReopen = resolve; });
  await live.route('**/mail/api/messages/demo-welcome-001', (route) => releaseReopen(route), { times: 1 });
  await live.getByRole('button', { name: 'Cancel', exact: true }).click();
  const reopenRoute = await reopen;
  await live.getByRole('button', { name: /Notes from our project review/ }).click();
  await live.locator('.reader').getByRole('heading', { name: 'Notes from our project review', exact: true }).waitFor();
  await reopenRoute.fulfill({ json: messages[0] });
  await live.evaluate(() => new Promise((resolve) => setTimeout(resolve, 100)));
  assert.equal(await focused(live), 'H2 Notes from our project review', 'a late Cancel does not move focus');
  // Cancel on a reply whose message was deleted elsewhere goes back to the list, with focus on Compose.
  await live.getByRole('button', { name: 'Reply', exact: true }).click();
  await live.route('**/mail/api/messages/demo-notes-0002', (route) => route.fulfill({ status: 404, json: { error: 'Message not found.' } }), { times: 1 });
  await live.getByRole('button', { name: 'Cancel', exact: true }).click();
  await live.getByText('Message not found.', { exact: true }).waitFor();
  assert.deepEqual([await live.getByText('Couldn’t open this message.').count(), await focused(live)], [0, 'BUTTON Compose'], 'a reply to a deleted message cancels to the list');
  // So does Cancel when a refresh while writing no longer lists the message.
  await live.getByRole('button', { name: /Notes from our project review/ }).click();
  await live.getByRole('button', { name: 'Reply', exact: true }).click();
  await live.route('**/mail/api/messages', (route) => route.fulfill({ json: mailData.get('index').filter((m) => m.id !== 'demo-notes-0002') }), { times: 1 });
  await live.getByRole('button', { name: 'Refresh', exact: true }).click();
  await live.getByRole('heading', { name: 'Example Mail inbox (1)', exact: true }).waitFor();
  await live.getByRole('button', { name: 'Cancel', exact: true }).click();
  await live.evaluate(() => new Promise((resolve) => setTimeout(resolve, 100)));
  assert.deepEqual([await live.locator('.reader h2').count(), await focused(live)], [0, 'BUTTON Compose'], 'a reply to an unlisted message cancels to the list');
  await live.getByRole('button', { name: 'Refresh', exact: true }).click();
  await live.getByRole('heading', { name: 'Example Mail inbox (2)', exact: true }).waitFor();

  // Reply with the sender's own Resend key: review first, then send. The key stays in page memory, never in browser storage.
  await live.getByRole('button', { name: /Your new inbox is ready/ }).click();
  await live.getByRole('button', { name: 'Reply', exact: true }).click();
  assert.equal(await live.getByRole('textbox', { name: 'To' }).inputValue(), 'alex@example.org');
  assert.equal(await live.getByRole('textbox', { name: 'Subject' }).inputValue(), 'Re: Your new inbox is ready');
  assert.equal(await live.evaluate(() => document.activeElement.tagName), 'TEXTAREA', 'a prefilled reply starts in the message');
  await live.getByRole('textbox', { name: 'Message' }).fill('Thanks, Alex.');
  await live.getByRole('button', { name: 'Review', exact: true }).click();
  await live.getByRole('heading', { name: 'Review before sending' }).waitFor();
  assert.equal(await live.evaluate(() => document.activeElement.textContent), 'Review before sending');
  await live.getByText('From: Morgan <hello@example.com>', { exact: true }).waitFor();
  await live.getByText('In reply to: Your new inbox is ready', { exact: true }).waitFor();
  await live.getByRole('button', { name: 'Send', exact: true }).click();
  await live.getByText('Paste your Resend API key. It starts with re_.', { exact: true }).waitFor();
  assert.equal(sends.length, 0);
  await live.getByRole('textbox', { name: 'Your Resend API key' }).fill('re_fictional_browser_key_0123');
  await live.getByRole('button', { name: 'Send', exact: true }).click();
  await live.getByText('Sent.', { exact: true }).waitFor();
  await live.locator('.reader').getByRole('heading', { name: 'Re: Your new inbox is ready', exact: true }).waitFor();
  assert.equal(await live.evaluate(() => document.activeElement.textContent), 'Re: Your new inbox is ready', 'after Send, focus is on the sent message');
  assert.equal(sends.length, 1);
  assert.deepEqual([sends[0].url, sends[0].key, sends[0].to, sends[0].subject, sends[0].text, sends[0].bcc],
    ['https://api.resend.com/emails', 'Bearer re_fictional_browser_key_0123', ['alex@example.org'], 'Re: Your new inbox is ready', 'Thanks, Alex.', ['hello@example.com']]);
  assert.equal(await live.locator('.message-list .item').count(), 1, 'the Sent list shows the record');
  // The Bcc copy comes back unsigned (no MAIL_HOOK_SIGNING_KEY here): the badge keeps the provider's answer and the delivered
  // Message-ID is marked unsigned.
  const copy = { messageId: '<ses-browser@delivery.example.test>', from: { value: [{ address: 'hello@example.com' }] }, to: { value: [{ address: 'alex@example.org' }] },
    subject: 'Re: Your new inbox is ready', text: 'Thanks, Alex.', dmarc: { status: { result: 'pass', header: { from: 'example.com' } } } };
  assert.equal((await fetch(url + 'mail/hook/browser-test-hook', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(copy) })).status, 200);
  await live.locator('.message-list .item').first().click();
  await live.locator('.reader').getByText('Delivered Message-ID: <ses-browser@delivery.example.test> (unsigned)', { exact: true }).waitFor();
  assert.deepEqual(await live.locator('.reader .badge.good').allInnerTexts(), ['Sent, unsigned copy received'], 'green from the provider, not from the copy');
  assert.ok(!(await live.evaluate(() => JSON.stringify([{ ...sessionStorage }, { ...localStorage }]))).includes('re_fictional'), 'the key is not in browser storage');
  assert.ok(!JSON.stringify([...mailData]).includes('re_fictional_browser_key'), 'the key is not stored on the server');
  // A sent record without a subject, as another inbox may serve, can still be followed up.
  await live.route('**/mail/api/sent/sent-*', async (route) => { const { subject, ...record } = await (await route.fetch()).json(); return route.fulfill({ json: record }); }, { times: 1 });
  await live.locator('.message-list .item').first().click();
  await live.locator('.reader').getByRole('heading', { name: '(no subject)', exact: true }).waitFor();
  await live.getByRole('button', { name: 'Follow up', exact: true }).click();
  await live.getByText('Replying to: (no subject)', { exact: true }).waitFor();
  assert.equal(await live.getByRole('textbox', { name: 'Subject' }).inputValue(), 'Re: (no subject)');
  await live.getByRole('button', { name: 'Cancel', exact: true }).click();
  await live.locator('.reader').getByRole('heading', { name: 'Re: Your new inbox is ready', exact: true }).waitFor();
  assert.equal(await focused(live), 'BUTTON Follow up', 'Cancel on a follow-up returns to Follow up on its sent message');
  await live.getByRole('button', { name: 'Compose', exact: true }).click();
  await live.getByRole('textbox', { name: 'To' }).fill('sam@example.net');
  await live.getByRole('textbox', { name: 'Subject' }).fill('Hello');
  await live.getByRole('textbox', { name: 'Message' }).fill('Hi Sam.');
  await live.getByRole('button', { name: 'Review', exact: true }).click();
  await live.getByText('Sending with the Resend key you entered. It is kept only while this page is open.', { exact: false }).waitFor();
  // A result the server could not save: the page stays on review, and Send asks again with the same key.
  const keys = [];
  const unsaved = { error: 'The provider refused the message, so nothing was sent, and its record could not be saved. Send it again in a minute to try again and save the result.',
    record: { id: 'sent-000000000000000000000000', status: 'pending' } };
  await live.route('**/mail/api/send', (route) => { keys.push(route.request().postDataJSON().key); return route.fulfill({ status: 503, json: unsaved }); }, { times: 1 });
  await live.getByRole('button', { name: 'Send', exact: true }).click();
  await live.getByText(unsaved.error, { exact: true }).waitFor();
  await live.route('**/mail/api/send', (route) => { keys.push(route.request().postDataJSON().key); return route.fulfill({ status: 202, json: { record: unsaved.record, duplicate: true, notice: 'Still being sent.' } }); }, { times: 1 });
  await live.getByRole('button', { name: 'Send', exact: true }).click();
  await live.getByText('Still being sent.', { exact: true }).waitFor();
  await live.getByRole('heading', { name: 'Review before sending' }).waitFor();
  assert.deepEqual([keys.length, keys[0] === keys[1]], [2, true], 'Send repeats with the same key');
  await live.getByRole('button', { name: 'Forget key', exact: true }).click();
  await live.getByRole('textbox', { name: 'Your Resend API key' }).waitFor();
  await live.getByRole('button', { name: 'Edit', exact: true }).click();
  await live.getByRole('button', { name: 'Cancel', exact: true }).click();
  await live.getByRole('button', { name: 'Inbox', exact: true }).click();
  await live.getByRole('button', { name: /Notes from our project review/ }).waitFor();
  assert.equal(sends.length, 1);

  await live.getByRole('button', { name: 'Lock', exact: true }).click();
  await live.getByRole('button', { name: 'Open inbox', exact: true }).waitFor();
  assert.equal(await live.evaluate(() => sessionStorage.getItem('mail-password')), null);
  assert.equal(await live.locator('.reader').count(), 0);
  assert.equal(await live.evaluate(() => document.body.classList.contains('reading')), false);
  assert.deepEqual(errors, [], 'authenticated reader handles failures without unhandled browser errors');
  assert.deepEqual(outbound, [], 'browser checks make no external requests');

  // Identity provider sign-in, end to end: the inbox (127.0.0.1) and the mock provider (localhost) are different sites.
  const dev = await startOidcDev();
  try {
    const sso = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const external = [];
    await sso.route('**/*', (route) => {
      const target = new URL(route.request().url());
      if (target.origin !== dev.site && target.origin !== dev.issuer) { external.push(target.href); return route.abort(); }
      return route.continue();
    });
    const page = await sso.newPage();
    page.on('pageerror', (error) => errors.push(error.message));
    page.on('dialog', (dialog) => dialog.accept());
    const signIn = async (name) => {
      await page.getByRole('button', { name: 'Sign in with your organization', exact: true }).click();
      await page.getByRole('link', { name }).click();
    };
    await page.goto(dev.site + '/mail');
    assert.equal(await page.getByRole('textbox', { name: 'Inbox password' }).count(), 0, 'the password form is hidden when password login is off');
    await signIn('Riley Example');
    await page.getByRole('heading', { name: 'Example Team inbox (3)', exact: true }).waitFor();
    await page.getByText('Riley Example · reader', { exact: true }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'Setup status' }).count(), 0, 'readers do not see admin controls');
    await page.getByRole('button', { name: /Your new inbox is ready/ }).click();
    await page.frameLocator('iframe').getByRole('heading', { name: 'Your new inbox is ready.' }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'Delete', exact: true }).count(), 0, 'readers cannot delete');
    const session = (await sso.cookies(dev.site)).find((c) => c.name === '__Host-inbox-session');
    assert.deepEqual([session.httpOnly, session.secure, session.sameSite, session.path], [true, true, 'Strict', '/']);
    assert.equal(await page.evaluate(() => document.cookie), '', 'scripts cannot read the session cookie');
    assert.equal(await page.evaluate(async () => (await fetch('/mail/api/messages/demo-checks-003', { method: 'DELETE' })).status), 403, 'the server refuses a reader delete');
    await page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await page.getByText('You’re signed out of the inbox.', { exact: false }).waitFor();
    assert.equal((await sso.cookies(dev.site)).some((c) => c.name === '__Host-inbox-session'), false);

    await signIn('Avery Example');
    await page.getByText('Avery Example · admin', { exact: true }).waitFor();
    await page.getByRole('button', { name: /A message with a failed sender check/ }).click();
    // The search shows only this message: after Delete no row is left to focus, so focus goes to the search box.
    await page.getByRole('searchbox', { name: 'Search mail' }).fill('failed sender');
    await page.getByRole('button', { name: 'Delete', exact: true }).click();
    await page.getByRole('heading', { name: 'Example Team inbox (2)', exact: true }).waitFor();
    assert.equal(await page.evaluate(() => document.activeElement.ariaLabel), 'Search mail', 'with no row left to show, Delete focuses the search box');
    await page.getByRole('button', { name: 'Sign out', exact: true }).click();

    await signIn('Casey Example');
    await page.getByText('Your account isn’t in a group that can open this inbox.', { exact: false }).waitFor();
    assert.equal(new URL(page.url()).search, '', 'the sign-in outcome is removed from the address bar');
    assert.deepEqual(dev.events.map((e) => e.event), ['signin_succeeded', 'access_denied', 'signout', 'signin_succeeded', 'message_deleted', 'signout', 'signin_denied']);
    assert.deepEqual(external, [], 'sign-in makes no requests beyond the inbox and its provider');
    assert.deepEqual(errors, [], 'IdP sign-in has no browser errors');
    await sso.close();
  } finally {
    await dev.close();
  }
  // The any-inbox reader: a static page on another origin opens this inbox by address, with the password in memory only.
  const readerFiles = new Map([['/reader/', 'reader/index.html'], ['/reader/reader.js', 'reader/reader.js'], ['/assets/inbox.css', 'assets/inbox.css']]);
  // Served with the headers the build writes for Netlify, as a host should.
  const [rule, ...lines] = (await readFile(new URL('_headers', publicRoot), 'utf8')).trim().split('\n');
  assert.equal(rule, '/reader/*');
  const readerHeaders = Object.fromEntries(lines.map((line) => line.trim().split(/: (.*)/s).slice(0, 2)));
  const readerServer = createServer(async (req, res) => {
    // Another site's page that tries to frame the reader.
    if (req.url === '/framer/') { res.writeHead(200, { 'Content-Type': 'text/html' }).end(`<iframe src="http://localhost:${readerServer.address().port}/reader/"></iframe>`); return; }
    const file = readerFiles.get(req.url);
    if (!file) { res.writeHead(404).end(); return; }
    res.writeHead(200, { 'Content-Type': { html: 'text/html', js: 'text/javascript', css: 'text/css' }[file.split('.').pop()], ...(req.url.startsWith('/reader/') ? readerHeaders : {}) });
    res.end(await readFile(new URL(file, publicRoot)));
  });
  await new Promise((resolve) => readerServer.listen(0, '127.0.0.1', resolve));
  try {
    const port = readerServer.address().port;
    readerOrigin = `http://127.0.0.1:${port}`;
    const inboxAddress = url.replace(/\/$/, '');
    const remote = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const elsewhere = [];
    // Fictional inboxes answered in the browser: one that allows only identity-provider sign-in (its cookie never crosses
    // origins), one with no discovery, one whose discovery redirects, and two with paged mail.
    const fakeCors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'GET, POST, DELETE' };
    const fakeInfo = (features) => ({ api: 'evolve-mail/1', software: 'evolve-inbox', version: '0.4.0', features });
    const fakeMessage = (id, subject) => ({ id, receivedAt: Date.parse('2026-11-30T12:00:00Z'), from: 'Riley <riley@example.net>', to: 'hello@example.com', subject, preview: subject, attachments: 0 });
    const fakeRequests = [];
    let releaseOlder;
    const olderHeld = new Promise((resolve) => { releaseOlder = resolve; });
    const fakes = {
      'https://oidc-only.example.test': { '/mail/api/info': () => fakeInfo(['cursor', 'sent', 'oidc']) },
      'https://no-info.example.test': {},
      'https://moved.example.test': { '/mail/api/info': () => ({ status: 302, headers: { Location: inboxAddress + '/mail/api/info' } }) },
      'https://first.example.test': {
        '/mail/api/info': () => fakeInfo(['cursor', 'sent', 'password']),
        '/mail/api/sent': () => ({ enabled: false, items: [] }),
        '/mail/api/messages': async (search) => search.has('before')
          ? (await olderHeld, { messages: [fakeMessage('first-old-0001', 'Older mail from the first inbox')], next: null })
          : { messages: [fakeMessage('first-new-0001', 'Newer mail from the first inbox')], next: '1.first-new-0001' },
      },
      'https://second.example.test': {
        '/mail/api/info': () => fakeInfo(['cursor', 'sent', 'password']),
        // A sent record with the same id as a message in the inbox.
        '/mail/api/sent': () => ({ enabled: false, items: [{ id: 'second-0001', subject: 'Sent from the second inbox', to: ['riley@example.net'], cc: [], createdAt: Date.parse('2026-11-30T13:00:00Z'), status: 'sent' }] }),
        '/mail/api/messages': () => ({ messages: [fakeMessage('second-0001', 'Mail in the second inbox')], next: null }),
        '/mail/api/messages/second-0001': () => fakeMessage('second-0001', 'Mail in the second inbox'),
      },
    };
    await remote.route('**/*', async (route) => {
      const target = new URL(route.request().url());
      const fake = fakes[target.origin];
      if (fake) {
        fakeRequests.push(route.request().method() + ' ' + target.href);
        if (route.request().method() === 'OPTIONS') return route.fulfill({ status: 204, headers: fakeCors });
        const answer = await fake[target.pathname]?.(target.searchParams);
        if (!answer) return route.fulfill({ status: 404, json: { error: 'not found' }, headers: fakeCors });
        return answer.status ? route.fulfill({ ...answer, headers: { ...fakeCors, ...answer.headers } }) : route.fulfill({ json: answer, headers: fakeCors });
      }
      if (![readerOrigin, `http://localhost:${port}`, inboxAddress].includes(target.origin)) { elsewhere.push(target.origin); return route.abort(); }
      return route.continue();
    });
    const page = await remote.newPage();
    page.on('pageerror', (e) => errors.push(e.message));
    page.on('dialog', (dialog) => dialog.accept());
    await page.goto(readerOrigin + '/reader/');
    await page.getByRole('heading', { name: 'Open an inbox', exact: true }).waitFor();
    await page.getByRole('textbox', { name: 'Inbox address' }).fill(inboxAddress);
    await page.getByRole('textbox', { name: 'Inbox password' }).fill('browser-test-password');
    await page.getByRole('button', { name: 'Open inbox', exact: true }).click();
    await page.getByRole('heading', { name: new RegExp('^127\\.0\\.0\\.1:\\d+ inbox \\(\\d+\\)$') }).waitFor();
    await page.getByRole('button', { name: /Notes from our project review/ }).click();
    await page.locator('.reader').getByRole('heading', { name: 'Notes from our project review', exact: true }).waitFor();
    assert.deepEqual(await page.evaluate(() => [sessionStorage.getItem('mail-node'), sessionStorage.getItem('mail-password'), localStorage.length]), [inboxAddress, null, 0],
      'the reader keeps the inbox address for this tab and the password only in memory');
    assert.ok(!page.url().includes('browser-test-password'));
    await page.getByRole('button', { name: /Your new inbox is ready/ }).click();
    await page.frameLocator('iframe').getByRole('heading', { name: 'Your new inbox is ready.' }).waitFor();
    assert.deepEqual([await page.evaluate(sink), await page.evaluate(policy, 'other')], ['TypeError', 'TypeError'], 'the reader enforces Trusted Types');
    // Sending works from a listed reader, with the password and the sender's own key in each request.
    await page.getByRole('button', { name: 'Compose', exact: true }).click();
    await page.getByRole('textbox', { name: 'To' }).fill('sam@example.net');
    await page.getByRole('textbox', { name: 'Subject' }).fill('From the reader');
    await page.getByRole('textbox', { name: 'Message' }).fill('Hi Sam.');
    await page.getByRole('button', { name: 'Review', exact: true }).click();
    await page.getByRole('textbox', { name: 'Your Resend API key' }).fill('re_fictional_reader_key_0123');
    await page.getByRole('button', { name: 'Send', exact: true }).click();
    await page.getByText('Sent.', { exact: true }).waitFor();
    assert.deepEqual([sends.length, sends.at(-1).to, sends.at(-1).subject], [2, ['sam@example.net'], 'From the reader']);
    await page.getByRole('button', { name: 'Lock', exact: true }).click();
    assert.equal(await page.getByRole('textbox', { name: 'Inbox address' }).inputValue(), inboxAddress, 'Lock keeps the address and drops the password');
    await page.getByRole('textbox', { name: 'Inbox address' }).fill('oidc-only.example.test');
    await page.getByRole('textbox', { name: 'Inbox password' }).fill('browser-test-password');
    await page.getByRole('button', { name: 'Open inbox', exact: true }).click();
    await page.getByText('This inbox signs in only through its identity provider. Open it at https://oidc-only.example.test/mail/.', { exact: true }).waitFor();
    // The password goes only to a server that names the contract, and never follows a redirect.
    for (const address of ['no-info.example.test', 'moved.example.test']) {
      await page.getByRole('textbox', { name: 'Inbox address' }).fill(address);
      await page.getByRole('textbox', { name: 'Inbox password' }).fill('browser-test-password');
      await page.getByRole('button', { name: 'Open inbox', exact: true }).click();
      await page.getByText(address === 'moved.example.test' ? 'Could not reach an inbox at that address.' : 'That address does not offer the evolve-mail/1 inbox API.', { exact: true }).waitFor();
    }
    assert.deepEqual(fakeRequests.filter((r) => !r.endsWith('/mail/api/info')), [], 'no request beyond discovery reached those servers');
    // An older page that arrives after Lock and a switch to another inbox is dropped.
    await page.getByRole('textbox', { name: 'Inbox address' }).fill('first.example.test');
    await page.getByRole('textbox', { name: 'Inbox password' }).fill('browser-test-password');
    await page.getByRole('button', { name: 'Open inbox', exact: true }).click();
    await page.getByRole('heading', { name: 'first.example.test inbox (1)', exact: true }).waitFor();
    const olderAnswer = page.waitForResponse((response) => response.url().includes('before='));
    await page.getByRole('button', { name: 'Load older messages', exact: true }).click();
    await page.getByRole('button', { name: 'Lock', exact: true }).click();
    await page.getByRole('textbox', { name: 'Inbox address' }).fill('second.example.test');
    await page.getByRole('textbox', { name: 'Inbox password' }).fill('browser-test-password');
    await page.getByRole('button', { name: 'Open inbox', exact: true }).click();
    await page.getByRole('heading', { name: 'second.example.test inbox (1)', exact: true }).waitFor();
    releaseOlder();
    await olderAnswer;
    await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 100)));
    assert.equal(await page.getByRole('heading', { name: 'second.example.test inbox (1)', exact: true }).count(), 1);
    assert.equal(await page.getByText('Older mail from the first inbox').count(), 0, 'the first inbox page is not added to the second');
    // Inbox and Sent rows with the same id are different rows: when the list switches under focus, as it does after Send,
    // focus does not land on the other list's row.
    await page.getByRole('button', { name: /Mail in the second inbox/ }).focus();
    await page.evaluate(() => switchView());
    await page.getByText('Sent mail', { exact: true }).waitFor();
    assert.notEqual(await focused(page), 'row Sent from the second inbox', 'focus stays off a Sent row with the same id');
    // Nor when the list switches while that message is open and focus is on nothing.
    await page.evaluate(() => switchView());
    await page.getByRole('button', { name: /Mail in the second inbox/ }).click();
    await page.locator('.reader').getByRole('heading', { name: 'Mail in the second inbox', exact: true }).waitFor();
    await page.evaluate(() => { document.activeElement.blur(); switchView(); });
    await page.getByText('Sent mail', { exact: true }).waitFor();
    assert.notEqual(await focused(page), 'row Sent from the second inbox', 'switching lists with a message open does not focus the other list');
    // Loading older mail from the keyboard puts focus on the first message it added.
    await page.getByRole('button', { name: 'Lock', exact: true }).click();
    await page.getByRole('textbox', { name: 'Inbox address' }).fill('first.example.test');
    await page.getByRole('textbox', { name: 'Inbox password' }).fill('browser-test-password');
    await page.getByRole('button', { name: 'Open inbox', exact: true }).click();
    await page.getByRole('heading', { name: 'first.example.test inbox (1)', exact: true }).waitFor();
    await page.getByRole('button', { name: 'Load older messages', exact: true }).focus();
    await page.keyboard.press('Enter');
    await page.getByRole('heading', { name: 'first.example.test inbox (2)', exact: true }).waitFor();
    assert.equal(await focused(page), 'row Older mail from the first inbox', 'focus moves to the first older message');
    // Asked for while focus was on nothing (the button activated without focusing it), focus stays where it was.
    await page.getByRole('button', { name: 'Lock', exact: true }).click();
    await page.getByRole('textbox', { name: 'Inbox password' }).fill('browser-test-password');
    await page.getByRole('button', { name: 'Open inbox', exact: true }).click();
    await page.getByRole('heading', { name: 'first.example.test inbox (1)', exact: true }).waitFor();
    assert.equal(await focused(page), 'nothing');
    await page.getByRole('button', { name: 'Load older messages', exact: true }).dispatchEvent('click');
    await page.getByRole('heading', { name: 'first.example.test inbox (2)', exact: true }).waitFor();
    assert.equal(await focused(page), 'nothing', 'focus is not moved when it was not on the button');
    // No other site can frame the reader.
    const framer = await remote.newPage();
    await framer.goto(readerOrigin + '/framer/', { waitUntil: 'load' });
    const framed = await Promise.all(framer.frames().slice(1).map((frame) => frame.evaluate(() => document.body?.innerText ?? '').catch(() => '')));
    assert.equal(framed.length, 1);
    assert.ok(!framed[0].includes('Open an inbox'), 'the reader refuses to load in a frame');
    await framer.close();
    // The same page on an origin the inbox does not list can discover it, but not open it.
    const unlisted = await remote.newPage();
    await unlisted.goto(`http://localhost:${port}/reader/`);
    await unlisted.getByRole('textbox', { name: 'Inbox address' }).fill(inboxAddress);
    await unlisted.getByRole('textbox', { name: 'Inbox password' }).fill('browser-test-password');
    await unlisted.getByRole('button', { name: 'Open inbox', exact: true }).click();
    await unlisted.getByText(`lists http://localhost:${port} in MAIL_READER_ORIGINS`, { exact: false }).waitFor();
    assert.deepEqual(elsewhere, [], 'the reader talks only to the inbox it was given');
    await remote.close();
  } finally {
    readerServer.close();
  }
  assert.deepEqual(errors, [], 'the any-inbox reader has no browser errors');
  console.log('Browser checks passed: demo, search, attachments, mobile layout, HTML isolation, authentication, setup status, late responses, retry, delete, compose and send, lock, IdP sign-in with roles and the any-inbox reader.');
} finally {
  await browser.close();
  await new Promise((resolve) => server.close(resolve));
}
