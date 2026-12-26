import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { test } from 'node:test';

// Compose passes only the variables it names. A setting missing from compose.yml would be dropped
// without a warning: MAIL_PASSWORD_LOGIN=off would leave the shared password on.
test('compose.yml passes every setting the inbox reads', async () => {
  const src = new URL('../src/', import.meta.url);
  const files = (await readdir(src)).filter((file) => file.endsWith('.mjs'));
  const code = (await Promise.all(files.map((file) => readFile(new URL(file, src), 'utf8')))).join('\n');
  const names = new Set([...code.matchAll(/setting\('(MAIL_[A-Z_]+)'\)/g)].map((match) => match[1]));
  // credential() also reads <name>_PREVIOUS and <name>_PREVIOUS_UNTIL for staged rotation.
  for (const name of ['MAIL_PASSWORD', 'MAIL_HOOK_SECRET']) names.add(name + '_PREVIOUS').add(name + '_PREVIOUS_UNTIL');
  // The server reads a few settings itself; the image fixes its listen address and port.
  const server = await readFile(new URL('../tools/serve-postgres.mjs', import.meta.url), 'utf8');
  const image = await readFile(new URL('../Dockerfile', import.meta.url), 'utf8');
  for (const [, name] of server.matchAll(/process\.env\.(MAIL_[A-Z_]+)/g)) if (!image.includes(name + '=')) names.add(name);
  assert.ok(names.has('MAIL_PASSWORD_LOGIN') && names.has('MAIL_OIDC_ENABLED') && names.size >= 19, 'the setting scan found the known settings');
  const compose = await readFile(new URL('../compose.yml', import.meta.url), 'utf8');
  assert.deepEqual([...names].filter((name) => !compose.includes(`${name}: \${${name}:`)), []);
});

// The inbox must not run as the superuser the official PostgreSQL image creates (docs/postgres.md).
test('compose runs the inbox as inbox_app, limited to the tables and sequence the migration creates', async () => {
  const read = (path) => readFile(new URL('../' + path, import.meta.url), 'utf8');
  const [compose, role, schema] = await Promise.all([read('compose.yml'), read('db/compose-role.sql'), read('db/001-inbox.sql')]);
  const service = (name) => compose.split(/\n(?=  [a-z-]+:\n)/).find((block) => block.startsWith(`  ${name}:\n`)) ?? '';
  assert.match(compose, /\n {2}DATABASE_URL: postgres:\/\/inbox:\$\{POSTGRES_PASSWORD:\?[^}]+\}@db:5432\/inbox\n/);
  assert.match(compose, /&app-database-url\n {2}DATABASE_URL: postgres:\/\/inbox_app:\$\{POSTGRES_APP_PASSWORD:\?[^}]+\}@db:5432\/inbox\n/);
  assert.match(service('migrate'), /<<: \*owner-database-url\n/);
  assert.match(service('inbox'), /<<: \*app-database-url\n/);
  assert.doesNotMatch(service('inbox'), /owner-database-url|POSTGRES_PASSWORD/);
  // Order: migrate creates the tables, db-role grants on them, then the inbox starts.
  assert.match(service('db-role'), /depends_on:\n {6}migrate:\n {8}condition: service_completed_successfully\n/);
  assert.match(service('inbox'), /depends_on:\n {6}db-role:\n {8}condition: service_completed_successfully\n/);
  assert.match(service('db-role'), /- \.\/db\/compose-role\.sql:\/compose-role\.sql:ro\n/);

  const created = (kind) => [...schema.matchAll(new RegExp(`CREATE ${kind} IF NOT EXISTS (\\w+)`, 'g'))].map((m) => m[1]).sort().join(', ');
  const grants = [...role.matchAll(/^GRANT (.+) ON (.+) TO inbox_app;$/gm)].map((m) => [m[1], m[2]]);
  assert.deepEqual(grants, [['SELECT, INSERT, UPDATE, DELETE', created('TABLE')], ['USAGE', 'SEQUENCE ' + created('SEQUENCE')]]);
  assert.match(role, /^ALTER ROLE inbox_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';$/m);
  assert.equal([...role.matchAll(/\b(GRANT|ALTER|CREATE)\b/g)].length, 4, 'one CREATE ROLE, one ALTER ROLE and two grants, nothing else');
  // The password goes into the inbox's database URL unencoded: anything but unreserved URL characters stops the step.
  assert.ok(role.includes(" OR :'app_password' !~ '^[A-Za-z0-9._~-]+$' AS app_password_bad \\gset\n"));
});
