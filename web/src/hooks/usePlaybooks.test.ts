import { describe, expect, it, vi } from 'vitest';
import { ListPlaybooksFilters, PlaybookPage } from '../api/client';
import { loadPlaybookSummaries } from './usePlaybooks';

describe('usePlaybooks pagination', () => {
  it('loads every library item when the total exceeds the default page size', async () => {
    const allPlaybooks = Array.from({ length: 425 }, (_, id) => ({
      id: id + 1,
      title: `Playbook ${id + 1}`,
    }));
    const fetchPage = vi.fn(async (filters: ListPlaybooksFilters = {}): Promise<PlaybookPage> => {
      const limit = filters.limit ?? 200;
      const offset = filters.offset ?? 0;
      return {
        playbooks: allPlaybooks.slice(offset, offset + limit),
        totalCount: allPlaybooks.length,
      };
    });

    const playbooks = await loadPlaybookSummaries(fetchPage);

    expect(playbooks).toHaveLength(425);
    expect(new Set(playbooks.map((playbook) => playbook.id)).size).toBe(425);
    expect(playbooks.map((playbook) => playbook.id)).toEqual(
      allPlaybooks.map((playbook) => playbook.id)
    );
    expect(fetchPage.mock.calls.map(([filters]) => filters?.offset)).toEqual([0, 200, 400]);
  });
});
