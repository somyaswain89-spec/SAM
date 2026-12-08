import { defineConfig } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const databasePath = join(tmpdir(), `sam-playwright-${process.pid}.db`);
const uploadPath = join(tmpdir(), `sam-playwright-uploads-${process.pid}`);
const credentials = {
  admin: process.env.SAM_ADMIN_PASSWORD ?? randomBytes(32).toString('base64url'),
  token: process.env.SAM_TOKEN_SECRET ?? randomBytes(48).toString('base64url'),
  governance: randomBytes(32).toString('base64url'),
  temporaryUser: randomBytes(32).toString('base64url'),
  reset: randomBytes(32).toString('base64url'),
  mismatch: randomBytes(32).toString('base64url'),
};
process.env.SAM_ADMIN_PASSWORD = credentials.admin;
process.env.SAM_E2E_GOVERNANCE_PASSWORD = credentials.governance;
process.env.SAM_E2E_TEMPORARY_PASSWORD = credentials.temporaryUser;
process.env.SAM_E2E_RESET_PASSWORD = credentials.reset;
process.env.SAM_E2E_MISMATCH_PASSWORD = credentials.mismatch;

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: 'http://127.0.0.1:5173',
    browserName: 'chromium',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  webServer: [
    {
      command: 'uv run alembic upgrade head && uv run uvicorn backend.app:app --host 127.0.0.1 --port 8000',
      cwd: '..',
      url: 'http://127.0.0.1:8000/health/ready',
      reuseExistingServer: false,
      timeout: 120_000,
      env: {
        APP_ENV: 'development',
        SAM_MODE: 'qa',
        DATABASE_URL: `sqlite:///${databasePath}`,
        SAM_ADMIN_EMAIL: 'admin@sam.local',
        SAM_ADMIN_PASSWORD: credentials.admin,
        SAM_TOKEN_SECRET: credentials.token,
        LOAD_SAMPLE_DATA: 'true',
        COOKIE_SECURE: 'false',
        CORS_ORIGINS: 'http://127.0.0.1:5173',
        UPLOAD_DIR: uploadPath,
        CELERY_TASK_ALWAYS_EAGER: 'true',
      },
    },
    {
      command: 'npm run dev -- --host 127.0.0.1 --strictPort',
      url: 'http://127.0.0.1:5173',
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
