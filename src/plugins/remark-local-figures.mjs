import { visit } from "unist-util-visit";

// Redraw this illustration from the post's own ten-bit test case. The original
// Markdown and its surrounding link to the author's source image stay intact.
const original =
	"https://i.ibb.co/YMDS5yX/Screenshot-2026-10-18-at-6-01-55-PM.png";
const figure = "/bankai/bit-vector.svg";
const alt =
	"Input 7, 3, 9, 0, 5 sets bits 0, 3, 5, 7 and 9; scanning left to right returns 0, 3, 5, 7, 9.";
export function remarkLocalFigures() {
	return (tree) =>
		visit(tree, (node) => {
			if (node.type === "image" && node.url === original) {
				node.url = figure;
				node.alt = alt;
			} else if (
				node.type === "html" &&
				node.value.includes(`src="${original}"`)
			) {
				node.value = node.value.replace(/<img\b[^>]*>/g, (img) =>
					img.includes(`src="${original}"`)
						? `<img src="${figure}" alt="${alt}" width="352" height="144">`
						: img,
				);
			}
		});
}
