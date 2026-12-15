import type { APIRoute } from "astro";
import { boardTitle } from "../utils/bankai";
import { getSortedPostsList } from "../utils/content-utils";
import { getPostUrlBySlug } from "../utils/url-utils";

export const GET: APIRoute = async () => {
	const posts = await getSortedPostsList();
	return Response.json(
		posts.map((post) => ({
			title: boardTitle(post),
			href: getPostUrlBySlug(post.slug),
			keywords: [
				boardTitle(post),
				post.data.title,
				post.data.category,
				...post.data.tags,
				post.data.description,
			]
				.join(" ")
				.toLowerCase(),
		})),
	);
};
