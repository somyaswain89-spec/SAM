import { expect, test } from '@playwright/test';

const adminPassword = process.env.SAM_ADMIN_PASSWORD!;
const governancePassword = process.env.SAM_E2E_GOVERNANCE_PASSWORD!;
const temporaryUserPassword = process.env.SAM_E2E_TEMPORARY_PASSWORD!;
const resetPassword = process.env.SAM_E2E_RESET_PASSWORD!;
const mismatchPassword = process.env.SAM_E2E_MISMATCH_PASSWORD!;

test('login, create persisted inventory, and record a finding workflow', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel('Email address').fill('admin@sam.local');
  await page.getByLabel('Password').fill(adminPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();

  await expect(page).toHaveURL('/');
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  await expect(page.getByText('Assets monitored')).toBeVisible();

  const assetId = `E2E-${Date.now()}`;
  const assetName = `qa-${assetId.toLowerCase()}.example`;
  await page.getByRole('link', { name: 'Asset inventory' }).click();
  await page.getByRole('button', { name: 'Add asset' }).click();
  const assetForm = page.locator('form');
  await assetForm.getByLabel('Asset ID').fill(assetId);
  await assetForm.getByLabel('Name or hostname').fill(assetName);
  await assetForm.getByLabel('Type').selectOption('Website');
  await assetForm.getByLabel('Classification').selectOption('External facing');
  await assetForm.getByLabel('Owner', { exact: true }).fill('E2E Verification');
  await assetForm.getByLabel('Environment').fill('QA');
  await assetForm.getByLabel('Criticality').selectOption('High');
  await page.getByRole('button', { name: 'Save asset' }).click();

  const assetRow = page.getByRole('row').filter({ hasText: assetId });
  await expect(assetRow).toContainText(assetName);
  await expect(assetRow).toContainText('External facing');
  await page.reload();
  await expect(page.getByRole('row').filter({ hasText: assetId })).toContainText(assetName);

  await page.getByRole('link', { name: 'Workflows' }).click();
  await expect(page.getByRole('heading', { name: 'Operational workflows' })).toBeVisible();
  await page.getByRole('combobox', { name: 'Asset', exact: true }).selectOption(assetId);
  await page.getByLabel('Reason and context').fill('E2E verifies a persisted scanner rescan request.');
  await page.getByRole('button', { name: 'Submit request' }).click();
  const workflowRow = page.getByRole('row').filter({ hasText: assetId });
  await expect(workflowRow).toContainText('Rescan');
  await expect(workflowRow).toContainText('Pending');

  await page.getByRole('link', { name: 'Containment' }).click();
  await expect(page.getByRole('heading', { name: 'Containment approvals' })).toBeVisible();
  await page.getByRole('combobox', { name: 'Asset', exact: true }).selectOption('SRV-2201');
  const impactPreview = page.locator('.impact-preview');
  await expect(impactPreview).toContainText(/Quarantine may interrupt access/);
  await expect(impactPreview).toContainText('customer-portal.acme.test');
  const impactAcknowledgement = page.getByRole('checkbox');
  await impactAcknowledgement.check();
  await page.getByRole('combobox', { name: 'Action', exact: true }).selectOption('Release');
  await expect(impactAcknowledgement).not.toBeChecked();
  await expect(impactPreview).toContainText(/Release may restore access/);
  await page.getByRole('combobox', { name: 'Action', exact: true }).selectOption('Quarantine');
  await expect(impactAcknowledgement).not.toBeChecked();
  await expect(impactPreview).toContainText(/Quarantine may interrupt access/);
  await impactAcknowledgement.check();
  await page.getByRole('button', { name: 'Submit for independent approval' }).click();
  const containmentRequest = page.locator('.request-card').filter({ hasText: 'SRV-2201' });
  await expect(containmentRequest).toContainText('Quarantine');
  await expect(containmentRequest).toContainText('Approval required');

  await page.getByRole('link', { name: 'Vulnerabilities' }).click();
  const startWork = page.getByRole('button', { name: /FND-\d+: Start work/ }).first();
  const findingId = (await startWork.textContent())?.split(':')[0];
  expect(findingId).toBeTruthy();
  const stateChange = page.waitForResponse(
    (response) =>
      response.url().includes(`/findings/${findingId}/state`) &&
      response.request().method() === 'PATCH' &&
      response.ok(),
  );
  await startWork.click();
  await stateChange;
  await page.getByLabel('Finding state').selectOption('In Progress');
  await expect(page.getByRole('row').filter({ hasText: findingId! })).toContainText('In Progress');
  await page.reload();
  await page.getByLabel('Finding state').selectOption('In Progress');
  await expect(page.getByRole('row').filter({ hasText: findingId! })).toContainText('In Progress');

  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(/\/login$/);
});

test('requester and independent approver complete a persisted governance exception', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Email address').fill('admin@sam.local');
  await page.getByLabel('Password').fill(adminPassword);
  const adminLoginResponse = page.waitForResponse((response) =>
    response.url().endsWith('/api/v1/auth/login') && response.request().method() === 'POST',
  );
  await page.getByRole('button', { name: 'Sign in' }).click();
  const adminSession = await (await adminLoginResponse).json() as { access_token: string };
  const createdUser = await page.request.post(new URL('/api/v1/auth/users', page.url()).href, {
    headers: { Authorization: `Bearer ${adminSession.access_token}`, 'Idempotency-Key': 'e2e-governance-user-create-0001' },
    data: { email: 'governance-e2e@sam.local', password: governancePassword, role: 'analyst' },
  });
  expect(createdUser.status()).toBe(201);

  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Email address').fill('governance-e2e@sam.local');
  await page.getByLabel('Password').fill(governancePassword);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  await page.getByRole('link', { name: 'Governance' }).click();
  await expect(page.getByRole('heading', { name: 'Governance' })).toBeVisible();
  await page.getByRole('combobox', { name: 'Asset' }).selectOption('WEB-1042');
  await page.getByLabel('Business justification').fill('Short deferral while the production patch is validated in staging.');
  await page.getByRole('button', { name: 'Submit for approval' }).click();
  const requestCard = page.locator('.request-card').filter({ hasText: 'Short deferral while the production patch is validated in staging.' });
  await expect(requestCard).toContainText('Pending');
  const cardText = await requestCard.textContent();
  const exceptionId = cardText?.match(/EX-[A-F0-9]+/)?.[0];
  expect(exceptionId).toBeTruthy();
  await expect(requestCard.getByRole('button', { name: 'Approve' })).toHaveCount(0);

  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Email address').fill('admin@sam.local');
  await page.getByLabel('Password').fill(adminPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('link', { name: 'Governance' }).click();
  const approvalCard = page.locator('.request-card').filter({ hasText: exceptionId! });
  await expect(approvalCard).toContainText('Pending');
  await approvalCard.getByLabel(`Review note for ${exceptionId}`).fill('Approved for a limited change window.');
  await approvalCard.getByRole('button', { name: 'Approve' }).click();
  await expect(approvalCard).toContainText('Approved');
  await expect(approvalCard).toContainText('Approved for a limited change window.');
});

test('local QA processes real asset import and export tasks and answers rescan guidance', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Email address').fill('admin@sam.local');
  await page.getByLabel('Password').fill(adminPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('link', { name: 'Asset inventory' }).click();

  const importedId = `IMP-${Date.now()}`;
  const importedName = `imported-${importedId.toLowerCase()}.example`;
  const importCsv = [
    'id,name,kind,classification,owner,environment,criticality,compliance,waf',
    `${importedId},${importedName},Website,External facing,QA Import,QA,High,91,Protected`,
  ].join('\n');
  await page.getByLabel('Import CSV or XLSX').setInputFiles({
    name: 'qa-assets.csv',
    mimeType: 'text/csv',
    buffer: Buffer.from(importCsv),
  });
  await page.getByRole('button', { name: 'Upload and validate' }).click();
  await expect(page.getByText('Import completed', { exact: true })).toBeVisible();
  await expect(page.getByText('1 processed of 1', { exact: false })).toBeVisible();
  await page.reload();
  await expect(page.getByRole('row').filter({ hasText: importedId })).toContainText(importedName);

  await page.getByRole('button', { name: 'Generate asset CSV export' }).click();
  await expect(page.getByText('Export completed', { exact: true })).toBeVisible();
  const exportDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download CSV' }).click();
  expect((await exportDownload).suggestedFilename()).toBe('sam-assets.csv');

  const duplicateCsv = [
    'id,name,kind,classification,owner,environment,criticality,compliance,waf',
    `${importedId},duplicate.example,Website,Internal facing,QA Import,QA,Low,,`,
  ].join('\n');
  await page.getByLabel('Import CSV or XLSX').setInputFiles({
    name: 'duplicate-assets.csv',
    mimeType: 'text/csv',
    buffer: Buffer.from(duplicateCsv),
  });
  await page.getByRole('button', { name: 'Upload and validate' }).click();
  await expect(page.getByText('Import completed_with_errors', { exact: true })).toBeVisible();
  await expect(page.getByText('1 rejected', { exact: false })).toBeVisible();
  const errorDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download row error report' }).click();
  expect((await errorDownload).suggestedFilename()).toBe('duplicate-assets.errors.csv');

  await page.getByRole('link', { name: 'AI security analyst' }).click();
  await page.getByPlaceholder(/Ask about a specific asset/).fill('How do I request an approved rescan?');
  await page.getByRole('button', { name: 'Ask analyst' }).click();
  await expect(page.getByText(/create a Rescan workflow with the asset, finding, reason/)).toBeVisible();
  await expect(page.getByText('rule-based-qa', { exact: false })).toBeVisible();
});

test('password reset UI validates the one-time flow and reports unavailable email delivery', async ({ page }) => {
  await page.goto('/login');
  await page.getByRole('link', { name: 'Forgot your password?' }).click();
  await expect(page.getByRole('heading', { name: 'Reset your password' })).toBeVisible();
  await page.getByLabel('Email address').fill('admin@sam.local');
  await page.getByRole('button', { name: 'Send reset link' }).click();
  await expect(page.getByRole('alert')).toContainText('Password reset email delivery is not configured');

  await page.goto('/reset-password?token=short-invalid-token');
  await expect(page.getByRole('heading', { name: 'Set a new password' })).toBeVisible();
  await page.getByLabel('New password', { exact: true }).fill(resetPassword);
  await page.getByLabel('Confirm new password').fill(mismatchPassword);
  await page.getByRole('button', { name: 'Update password' }).click();
  await expect(page.getByText('Passwords do not match')).toBeVisible();
  await page.getByLabel('Confirm new password').fill(resetPassword);
  await page.getByRole('button', { name: 'Update password' }).click();
  await expect(page.getByRole('alert')).toContainText('Request validation failed');
});

test('administrator can create, deactivate, and restore a user account', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Email address').fill('admin@sam.local');
  await page.getByLabel('Password').fill(adminPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('link', { name: 'User administration' }).click();
  await expect(page.getByRole('heading', { name: 'User administration' })).toBeVisible();

  const email = `account-${Date.now()}@sam.local`;
  await page.getByLabel('Work email').fill(email);
  await page.getByLabel('Temporary password').fill(temporaryUserPassword);
  await page.getByRole('combobox', { name: 'Role', exact: true }).selectOption('application_owner');
  await page.getByRole('button', { name: 'Create account' }).click();
  await expect(page.getByRole('row').filter({ hasText: email }).getByLabel(`Role for ${email}`)).toHaveValue('application_owner');
  await expect(page.getByRole('status')).toContainText(`Created ${email}`);

  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Email address').fill(email);
  await page.getByLabel('Password').fill(temporaryUserPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).toHaveURL(/\/owner$/);
  await expect(page.getByRole('link', { name: 'My assets' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Lifecycle notifications' })).toHaveCount(0);
  await page.goto('/lifecycle-notifications');
  await expect(page).toHaveURL(/\/owner$/);

  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Email address').fill('admin@sam.local');
  await page.getByLabel('Password').fill(adminPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('link', { name: 'User administration' }).click();

  const row = page.getByRole('row').filter({ hasText: email });
  await row.getByRole('button', { name: 'Deactivate' }).click();
  await expect(row).toContainText('Inactive');
  await row.getByRole('button', { name: 'Reactivate' }).click();
  await expect(row).toContainText('Active');
  await row.getByLabel(`Role for ${email}`).selectOption('analyst');
  await row.getByRole('button', { name: 'Save role' }).click();
  await expect(row.getByLabel(`Role for ${email}`)).toHaveValue('analyst');

  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Email address').fill(email);
  await page.getByLabel('Password').fill(temporaryUserPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('link', { name: 'Lifecycle notifications' })).toBeVisible();
  await page.getByRole('link', { name: 'Lifecycle notifications' }).click();
  await expect(page.getByRole('heading', { name: 'Lifecycle notifications' })).toBeVisible();

  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Email address').fill('admin@sam.local');
  await page.getByLabel('Password').fill(adminPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('link', { name: 'User administration' }).click();
  await row.getByLabel(`Role for ${email}`).selectOption('auditor');
  await row.getByRole('button', { name: 'Save role' }).click();

  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Email address').fill(email);
  await page.getByLabel('Password').fill(temporaryUserPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();
  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole('link', { name: 'Lifecycle notifications' })).toHaveCount(0);
  await page.goto('/lifecycle-notifications');
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
});

test('attack surface records an authorized domain and clearly blocks unconfigured discovery', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Email address').fill('admin@sam.local');
  await page.getByLabel('Password').fill(adminPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('link', { name: 'Attack surface' }).click();
  await expect(page.getByRole('heading', { name: 'Attack surface' })).toBeVisible();
  await expect(page.locator('.notice.warning')).toContainText('Set CERTSPOTTER_API_TOKEN on the API and worker');

  const domain = `authorized-${Date.now()}.example.com`;
  await page.getByLabel('Registered root domain').fill(domain);
  await page.getByLabel('Authorization basis').fill('Approved under E2E authorization record SEC-7781.');
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Register authorized domain' }).click();

  const targetRow = page.getByRole('row').filter({ hasText: domain });
  await expect(targetRow).toContainText('Active');
  await expect(targetRow).toContainText('Approved under E2E authorization record SEC-7781.');
  await expect(targetRow.getByRole('button', { name: 'Discover' })).toBeDisabled();
  await expect(page.getByText(/SAM does not probe, crawl, or scan the returned hostnames/)).toBeVisible();
});

test('attack-path relationships require a separate evidence-backed verification action', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Email address').fill('admin@sam.local');
  await page.getByLabel('Password').fill(adminPassword);
  await page.getByRole('button', { name: 'Sign in' }).click();

  const sourceId = `VERIFY-SRC-${Date.now()}`;
  const targetId = `VERIFY-DST-${Date.now()}`;
  const sourceName = `verify-${sourceId.toLowerCase()}.example.test`;
  const targetName = `verify-${targetId.toLowerCase()}.example.test`;
  for (const [assetId, assetName] of [[sourceId, sourceName], [targetId, targetName]]) {
    await page.getByRole('link', { name: 'Asset inventory' }).click();
    await page.getByRole('button', { name: 'Add asset' }).click();
    const form = page.locator('form');
    await form.getByLabel('Asset ID').fill(assetId);
    await form.getByLabel('Name or hostname').fill(assetName);
    await form.getByLabel('Type').selectOption('Server');
    await form.getByLabel('Owner', { exact: true }).fill('E2E Verification');
    await form.getByLabel('Environment').fill('QA');
    await form.getByLabel('Criticality').selectOption('High');
    await page.getByRole('button', { name: 'Save asset' }).click();
    await expect(page.getByRole('row').filter({ hasText: assetId })).toBeVisible();
  }

  await page.getByRole('link', { name: 'Attack paths' }).click();
  await page.getByLabel('From asset').selectOption(sourceId);
  await page.getByLabel('To asset').selectOption(targetId);
  await page.getByRole('textbox', { name: 'Relationship' }).fill('depends_on');
  await page.getByLabel('Evidence').fill('Imported dependency record for review.');
  await page.getByRole('button', { name: 'Save relationship' }).click();
  await page.getByRole('button', { name: `Inspect ${sourceName} to ${targetName}` }).click();
  const reviewedEvidence = 'Reviewed the approved network dependency record.';
  page.once('dialog', (dialog) => dialog.accept(reviewedEvidence));
  await page.getByRole('button', { name: 'Verify relationship' }).click();
  await expect(page.getByText('verified · confidence 100%')).toBeVisible();
  await expect(page.getByRole('paragraph').filter({ hasText: reviewedEvidence })).toBeVisible();
});
