const API_BASE = '/api';

export interface Policy {
  id: string;
  name?: string;
  src_zone?: string;
  dst_zone?: string;
  src_addr?: string[];
  dst_addr?: string[];
  service?: string[];
  action: string;
  log: boolean;
  enabled: boolean;
  schedule?: string;
  nat_mode?: string;
}

export interface PolicyListResponse {
  policies: Policy[];
  count: number;
}

export interface ApiError {
  error: string;
}

async function request(
  input: RequestInfo | URL,
  init?: RequestInit,
): Promise<Response> {
  const res = await fetch(input, {
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  if (!res.ok) {
    const err = (await res.json().catch(() => ({}))) as ApiError;
    throw new Error(err.error ?? `HTTP ${res.status}`);
  }
  return res;
}

export async function listPolicies(): Promise<Policy[]> {
  const res = await request(`${API_BASE}/v1/policies`);
  const data = (await res.json()) as PolicyListResponse;
  return data.policies;
}

export async function createPolicy(policy: Omit<Policy, 'id'>): Promise<Policy> {
  const res = await request(`${API_BASE}/v1/policies`, {
    method: 'POST',
    body: JSON.stringify(policy),
  });
  return (await res.json()) as Policy;
}

export async function getPolicy(id: string): Promise<Policy> {
  const res = await request(`${API_BASE}/v1/policies/${encodeURIComponent(id)}`);
  return (await res.json()) as Policy;
}

export async function updatePolicy(
  id: string,
  policy: Partial<Policy>,
): Promise<Policy> {
  const res = await request(`${API_BASE}/v1/policies/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(policy),
  });
  return (await res.json()) as Policy;
}

export async function deletePolicy(id: string): Promise<void> {
  await request(`${API_BASE}/v1/policies/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export async function applyPolicies(): Promise<{
  commands: string[];
  count: number;
  applied: boolean;
}> {
  const res = await request(`${API_BASE}/v1/apply`, { method: 'POST' });
  return (await res.json()) as {
    commands: string[];
    count: number;
    applied: boolean;
  };
}
