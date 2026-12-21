import { execSync } from 'node:child_process';
import { config } from 'dotenv';
import pg from 'pg';

/**
 * Creates (if needed) and migrates a dedicated test database, derived from
 * DATABASE_URL by appending "_test" to the database name, unless
 * TEST_DATABASE_URL is set.
 */
export default async function setup() {
  config({ path: '../../.env', quiet: true });
  const base = process.env.DATABASE_URL;
  if (!base && !process.env.TEST_DATABASE_URL)
    throw new Error('Set DATABASE_URL or TEST_DATABASE_URL to run integration tests.');
  const testUrl =
    process.env.TEST_DATABASE_URL ??
    (() => {
      const u = new URL(base!);
      u.pathname = `${u.pathname.replace(/^\//, '')}_test`;
      return u.toString();
    })();
  const dbName = new URL(testUrl).pathname.replace(/^\//, '');

  const admin = new pg.Client({ connectionString: base ?? testUrl });
  await admin.connect();
  const exists = await admin.query('SELECT 1 FROM pg_database WHERE datname = $1', [dbName]);
  if (exists.rowCount === 0) await admin.query(`CREATE DATABASE "${dbName.replace(/"/g, '')}"`);
  await admin.end();

  execSync('npx prisma migrate deploy', {
    env: { ...process.env, DATABASE_URL: testUrl },
    stdio: 'pipe',
  });
  process.env.TEST_DATABASE_URL = testUrl;
}
