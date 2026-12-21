// Check a running inbox, or any other server, against evolve-mail/1: npm run conformance
// Settings come from the environment, never from arguments or URLs:
//   MAIL_CONFORMANCE_URL            where the inbox is, such as https://mail.example.com (required)
//   MAIL_CONFORMANCE_PASSWORD       an admin credential for that inbox (required)
//   MAIL_CONFORMANCE_HOOK_SECRET    optional: deliver three fictional messages, page through them and delete them again
//   MAIL_CONFORMANCE_READER_ORIGIN  optional: an origin listed in the inbox's MAIL_READER_ORIGINS
// Without a hook secret every check only reads. No check sends mail. Wrong-password checks leave auth_rejected events.
import { conformance } from '../test/conformance/evolve-mail-1.mjs';

const { MAIL_CONFORMANCE_URL: url = '', MAIL_CONFORMANCE_PASSWORD: password = '' } = process.env;
if (!url || !password) {
  console.error('Set MAIL_CONFORMANCE_URL and MAIL_CONFORMANCE_PASSWORD (see the top of tools/conformance.mjs).');
  process.exit(2);
}
conformance({ base: url.replace(/\/+$/, '').replace(/\/mail$/, ''), password, hook: process.env.MAIL_CONFORMANCE_HOOK_SECRET ?? '',
  readerOrigin: process.env.MAIL_CONFORMANCE_READER_ORIGIN ?? '', label: new URL(url).host });
