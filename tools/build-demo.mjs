import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { renderPage } from '../src/inbox.mjs';
import { messages } from '../demo/messages.mjs';

const out = fileURLToPath(new URL('../public/', import.meta.url));
await mkdir(out + '/assets', { recursive: true });
let page = renderPage({ label: 'Evolve Inbox', demoMessages: messages });
const style = /<style>([\s\S]*?)<\/style>/.exec(page);
const script = /<script>([\s\S]*?)<\/script>/.exec(page);
await writeFile(out + '/assets/inbox.css', style[1].trim() + '\n');
await writeFile(out + '/assets/inbox.js', script[1].trim() + '\n');
page = page.replace(style[0], '<link rel="stylesheet" href="./assets/inbox.css">')
  .replace(script[0], '<script src="./assets/inbox.js" defer></script>')
  .replace('</head>', '<meta name="description" content="Try Evolve Inbox with fictional messages: formatted mail, plain text, attachments and sender checks.">\n<link rel="canonical" href="https://www.evolvetech.dev/play/evolve-inbox/">\n</head>');
await writeFile(out + '/index.html', page);

// The reader that opens any inbox by address (docs/evolve-mail-1.md). A static page: host it on an origin the inbox lists
// in MAIL_READER_ORIGINS. Whoever serves it sees what is typed into it, so each inbox also serves its own reader at /mail.
await mkdir(out + '/reader', { recursive: true });
let reader = renderPage({ label: 'Evolve Inbox', remote: true });
const readerScript = /<script>([\s\S]*?)<\/script>/.exec(reader);
await writeFile(out + '/reader/reader.js', readerScript[1].trim() + '\n');
// Any https inbox may be opened; nothing else loads. http only on the loopback hosts the reader accepts for development.
const readerPolicy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src https: http://localhost:* " +
  "http://127.0.0.1:*; img-src data: blob:; frame-src 'self'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types mail-frame";
reader = reader.replace(/<style>[\s\S]*?<\/style>/, '<link rel="stylesheet" href="../assets/inbox.css">')
  .replace(readerScript[0], '<script src="./reader.js" defer></script>')
  // The policy comes first so it covers everything the page loads, wherever the page is hosted.
  .replace('<meta charset="utf-8">\n', `<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="${readerPolicy}">\n<meta name="referrer" content="no-referrer">\n`);
await writeFile(out + '/reader/index.html', reader);
// Headers only a server can send (Netlify reads _headers from the published folder). frame-ancestors has no effect in a
// meta tag: without these headers another site could frame the reader and trick clicks such as Delete or Send.
await writeFile(out + '/_headers', `/reader/*
  Content-Security-Policy: ${readerPolicy}; frame-ancestors 'none'
  X-Frame-Options: DENY
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
`);
console.log('Built public demo from fictional messages. No mailbox API or credentials are used.');
