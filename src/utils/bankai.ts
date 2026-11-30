import type { PostForList } from './content-utils';

// These are presentation titles, not changes to the entries or their slugs.
const covers: Record<string, { title: string; label: string }> = {
	bitmap_sort: { title: 'Bitmap Sort', label: 'Study' },
	codegate2026: { title: 'CODEGATE 2026: Retrospective', label: 'CTF Log' },
};

export function boardTitle({ slug, data }: PostForList): string {
	return covers[slug]?.title ?? data.title.replace(/^\[([^\]]+)\]\s*(.+)$/, '$1 / $2');
}

export function boardLabel({ slug, data }: PostForList): string {
	return covers[slug]?.label ?? (data.category?.trim() || 'Note');
}

export function isoDate(date: Date): string {
	return date.toISOString().slice(0, 10);
}
