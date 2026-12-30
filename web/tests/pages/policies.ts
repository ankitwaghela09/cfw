import { Locator, Page, expect } from '@playwright/test';

export class PoliciesPage {
  readonly page: Page;
  readonly heading: Locator;
  readonly addPolicyButton: Locator;
  readonly table: Locator;
  readonly emptyState: Locator;
  readonly noPoliciesMessage: Locator;

  constructor(page: Page) {
    this.page = page;
    this.heading = page.getByRole('heading', { name: 'Firewall Policies' });
    this.addPolicyButton = page.getByRole('button', { name: '+ Add Policy' });
    this.table = page.locator('table');
    this.emptyState = page.getByText('No policies configured.');
    this.noPoliciesMessage = page.getByText('No policies configured.');
  }

  async goto() {
    await this.page.goto('/');
    await expect(this.heading).toBeVisible();
  }

  async tableRowCount() {
    return this.table.locator('tbody tr').count();
  }

  async getRowById(policyId: string) {
    return this.table.locator(`tbody tr`).filter({ hasText: policyId });
  }

  async clickEdit(policyId: string) {
    await this.getRowById(policyId).getByRole('button', { name: 'Edit' }).click();
  }

  async clickDelete(policyId: string) {
    await this.getRowById(policyId).getByRole('button', { name: 'Delete' }).click();
  }

  async expectPolicyRow(policyId: string, opts: {
    name?: string;
    srcZone?: string;
    dstZone?: string;
    service?: string;
    action?: string;
    enabled?: boolean;
  }) {
    const row = this.getRowById(policyId);
    await expect(row).toBeVisible();
    if (opts.name !== undefined) {
      await expect(row.getByText(opts.name, { exact: false })).toBeVisible();
    }
    if (opts.srcZone !== undefined) {
      await expect(row.getByText(opts.srcZone)).toBeVisible();
    }
    if (opts.dstZone !== undefined) {
      await expect(row.getByText(opts.dstZone)).toBeVisible();
    }
    if (opts.service !== undefined) {
      await expect(row.getByText(opts.service)).toBeVisible();
    }
    if (opts.action !== undefined) {
      await expect(row.getByText(opts.action)).toBeVisible();
    }
    if (opts.enabled !== undefined) {
      const enabledIndicator = row.getByText(opts.enabled ? '✓' : '✗');
      await expect(enabledIndicator).toBeVisible();
    }
  }

  async expectNoPolicies() {
    await expect(this.emptyState).toBeVisible();
    await expect(this.table.locator('tbody tr')).toHaveCount(0);
  }

  async expectPolicyCount(count: number) {
    await expect(this.table.locator('tbody tr')).toHaveCount(count);
  }

  async confirmDialog(action: 'accept' | 'dismiss') {
    this.page.once('dialog', async (dialog) => {
      if (action === 'accept') {
        await dialog.accept();
      } else {
        await dialog.dismiss();
      }
    });
  }
}
