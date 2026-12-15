import type { PostForList } from "./content-utils";

// These are presentation titles, not changes to the entries or their slugs.
const covers: Record<string, string> = {
	bitmap_sort: "Bitmap Sort",
	codegate2026: "CODEGATE 2026: Retrospective",
};

export function boardTitle({ slug, data }: PostForList): string {
	return covers[slug] ?? data.title.replace(/^\[([^\]]+)\]\s*(.+)$/, "$1 / $2");
}

export function boardLabel({ data }: PostForList): string {
	return data.category?.trim() || "Uncategorized";
}

export function isoDate(date: Date): string {
	return date.toISOString().slice(0, 10);
}
