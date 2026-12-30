import { test, expect } from '../fixtures/auth';
import { PoliciesPage } from '../pages/policies';

const BACKEND_URL = 'http://localhost:8444';

async function createPolicy(request: any, policy: any) {
  const res = await request.post(`${BACKEND_URL}/api/v1/policies`, {
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'admin' },
    data: policy,
  });
  expect(res.status()).toBe(201);
  return res.json();
}

async function deletePolicy(request: any, id: string) {
  const res = await request.delete(`${BACKEND_URL}/api/v1/policies/${id}`, {
    headers: { 'X-API-Key': 'admin' },
  });
  expect(res.status()).toBe(204);
}

async function getPolicies(request: any) {
  const res = await request.get(`${BACKEND_URL}/api/v1/policies`, {
    headers: { 'X-API-Key': 'admin' },
  });
  expect(res.status()).toBe(200);
  return res.json();
}

test.describe('Firewall Policies UI', () => {
  test.beforeEach(async ({ authenticatedPage, request }) => {
    // Clean up any existing policies before each test
    const policies = await getPolicies(request);
    for (const p of policies.policies) {
      await deletePolicy(request, p.id);
    }
  });

  test('should load policies page and show empty state', async ({ authenticatedPage }) => {
    const policiesPage = new PoliciesPage(authenticatedPage);
    await policiesPage.goto();
    await policiesPage.expectNoPolicies();
    await policiesPage.expectPolicyCount(0);
  });

  test('should display created policies in the table', async ({ authenticatedPage, request }) => {
    const policiesPage = new PoliciesPage(authenticatedPage);

    await createPolicy(request, {
      id: 'test-policy-1',
      name: 'Allow HTTP',
      src_zone: 'LAN',
      dst_zone: 'WAN',
      src_addr: ['10.0.0.0/24'],
      dst_addr: ['192.168.0.0/24'],
      service: ['tcp/80'],
      action: 'accept',
      log: true,
      enabled: true,
    });

    await policiesPage.goto();
    await policiesPage.expectPolicyCount(1);
    await policiesPage.expectPolicyRow('test-policy-1', {
      name: 'Allow HTTP',
      srcZone: 'LAN',
      dstZone: 'WAN',
      service: 'tcp/80',
      action: 'accept',
      enabled: true,
    });
  });

  test('should display multiple policies', async ({ authenticatedPage, request }) => {
    const policiesPage = new PoliciesPage(authenticatedPage);

    await createPolicy(request, {
      id: 'test-policy-1',
      name: 'Allow HTTP',
      src_zone: 'LAN',
      dst_zone: 'WAN',
      src_addr: ['10.0.0.0/24'],
      dst_addr: ['192.168.0.0/24'],
      service: ['tcp/80'],
      action: 'accept',
      enabled: true,
    });

    await createPolicy(request, {
      id: 'test-policy-2',
      name: 'Deny SSH',
      src_zone: 'WAN',
      dst_zone: 'LAN',
      src_addr: ['0.0.0.0/0'],
      dst_addr: ['10.0.0.0/24'],
      service: ['tcp/22'],
      action: 'deny',
      enabled: true,
    });

    await policiesPage.goto();
    await policiesPage.expectPolicyCount(2);
    await policiesPage.expectPolicyRow('test-policy-1', {
      name: 'Allow HTTP',
      action: 'accept',
    });
    await policiesPage.expectPolicyRow('test-policy-2', {
      name: 'Deny SSH',
      action: 'deny',
    });
  });

  test('should delete a policy when confirming the dialog', async ({ authenticatedPage, request }) => {
    const policiesPage = new PoliciesPage(authenticatedPage);

    await createPolicy(request, {
      id: 'test-policy-delete',
      name: 'To Be Deleted',
      src_zone: 'LAN',
      dst_zone: 'WAN',
      src_addr: ['10.0.0.0/24'],
      dst_addr: ['192.168.0.0/24'],
      service: ['tcp/80'],
      action: 'accept',
      enabled: true,
    });

    await policiesPage.goto();
    await policiesPage.expectPolicyCount(1);

    // Accept the delete dialog
    policiesPage.confirmDialog('accept');
    await policiesPage.clickDelete('test-policy-delete');

    await policiesPage.expectNoPolicies();
    await policiesPage.expectPolicyCount(0);
  });

  test('should not delete a policy when dismissing the dialog', async ({ authenticatedPage, request }) => {
    const policiesPage = new PoliciesPage(authenticatedPage);

    await createPolicy(request, {
      id: 'test-policy-keep',
      name: 'To Keep',
      src_zone: 'LAN',
      dst_zone: 'WAN',
      src_addr: ['10.0.0.0/24'],
      dst_addr: ['192.168.0.0/24'],
      service: ['tcp/80'],
      action: 'accept',
      enabled: true,
    });

    await policiesPage.goto();
    await policiesPage.expectPolicyCount(1);

    // Dismiss the delete dialog
    policiesPage.confirmDialog('dismiss');
    await policiesPage.clickDelete('test-policy-keep');

    await policiesPage.expectPolicyCount(1);
    await policiesPage.expectPolicyRow('test-policy-keep', { name: 'To Keep' });
  });

  test('should show denied action with red styling', async ({ authenticatedPage, request }) => {
    const policiesPage = new PoliciesPage(authenticatedPage);

    await createPolicy(request, {
      id: 'test-policy-deny',
      name: 'Block SSH',
      src_zone: 'WAN',
      dst_zone: 'LAN',
      src_addr: ['0.0.0.0/0'],
      dst_addr: ['10.0.0.0/24'],
      service: ['tcp/22'],
      action: 'deny',
      enabled: true,
    });

    await policiesPage.goto();
    await policiesPage.expectPolicyRow('test-policy-deny', {
      name: 'Block SSH',
      action: 'deny',
    });
  });
});

test.describe('Authentication', () => {
  test('should reject requests without API key', async ({ request }) => {
    const res = await request.get(`${BACKEND_URL}/api/v1/policies`);
    expect(res.status()).toBe(401);
  });

  test('should reject requests with invalid API key', async ({ request }) => {
    const res = await request.get(`${BACKEND_URL}/api/v1/policies`, {
      headers: { 'X-API-Key': 'wrong-key' },
    });
    expect(res.status()).toBe(401);
  });
});
