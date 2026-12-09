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
  const createdUser = await page.request.post('http://127.0.0.1:5173/api/v1/auth/users', {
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

test('local QA processes real asset import and export tasks and answers rescan guidance', async 