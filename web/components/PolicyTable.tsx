'use client';

import { useEffect, useState } from 'react';
import { Trash2, Edit3 } from 'lucide-react';
import { listPolicies, deletePolicy, Policy } from '@/lib/api';

function cn(...classes: (string | boolean | undefined)[]): string {
  return classes.filter(Boolean).join(' ');
}

export default function PolicyTable() {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const data = await listPolicies();
        if (!cancelled) setPolicies(data);
      } catch (e) {
        if (!cancelled)
          setError(e instanceof Error ? e.message : 'Unknown error');
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const handleDelete = async (id: string) => {
    if (!window.confirm('Delete this policy?')) return;
    try {
      await deletePolicy(id);
      setPolicies(policies.filter((p) => p.id !== id));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Delete failed');
    }
  };

  if (loading) return <div className="p-4">Loading policies...</div>;
  if (error)
    return <div className="p-4 text-red-500">{error}</div>;

  return (
    <div className="p-4 space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Firewall Policies</h1>
        <button className="btn-primary" onClick={() => {}}>
          + Add Policy
        </button>
      </div>

      <div className="overflow-hidden shadow-sm border border-border rounded-md">
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="bg-muted text-muted-foreground">
              <tr>
                <th className="p-3">ID</th>
                <th className="p-3">Name</th>
                <th className="p-3">Src Zone</th>
                <th className="p-3">Dst Zone</th>
                <th className="p-3">Service</th>
                <th className="p-3">Action</th>
                <th className="p-3">Enabled</th>
                <th className="p-3">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {policies.length === 0 ? (
                <tr>
                  <td colSpan={8} className="p-4 text-muted-foreground text-center">
                    No policies configured.
                  </td>
                </tr>
              ) : (
                policies.map((p) => (
                  <tr key={p.id} className="hover:bg-accent/50">
                    <td className="p-3 font-mono text-xs">{p.id}</td>
                    <td className="p-3">{p.name ?? '-'}</td>
                    <td className="p-3">{p.src_zone ?? 'any'}</td>
                    <td className="p-3">{p.dst_zone ?? 'any'}</td>
                    <td className="p-3">
                      {(p.service ?? []).join(', ') || 'any'}
                    </td>
                    <td className="p-3">
                      <span
                        className={`px-2 py-1 rounded text-xs ${
                          p.action === 'accept'
                            ? 'bg-green-100 text-green-700'
                            : 'bg-red-100 text-red-700'
                        }`}
                      >
                        {p.action}
                      </span>
                    </td>
                    <td className="p-3">
                      {p.enabled ? (
                        <span className="text-green-600">✓</span>
                      ) : (
                        <span className="text-muted-foreground">✗</span>
                      )}
                    </td>
                    <td className="p-3 flex gap-2">
                      <button
                        className={cn(
                          'inline-flex items-center justify-center rounded-md border border-border bg-secondary px-3 py-1 text-xs font-medium text-secondary-foreground hover:bg-secondary-hover transition-colors',
                          'disabled:opacity-50 disabled:pointer-events-none',
                        )}
                        title="Edit"
                        onClick={() => {}}
                      >
                        <Edit3 className="w-4 h-4" />
                      </button>
                      <button
                        className={cn(
                          'inline-flex items-center justify-center rounded-md border border-border bg-destructive px-3 py-1 text-xs font-medium text-destructive-foreground hover:bg-destructive/90 transition-colors',
                          'disabled:opacity-50 disabled:pointer-events-none',
                        )}
                        title="Delete"
                        onClick={() => handleDelete(p.id)}
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
