import { definePlugin } from "@expressive-code/core";
import { h, select, selectAll } from "@expressive-code/core/hast";

// A printed label outside the scroller; keep the real title, code, and native copy button intact.
export function pluginLanguageBadge() {
	return definePlugin({
		name: "Reader code labels",
		hooks: {
			postprocessRenderedBlockGroup({ renderData }) {
				for (const frame of selectAll("figure.frame", renderData.groupAst)) {
					const pre = select("pre", frame);
					if (!pre) continue;
					const language = String(
						pre.properties.dataLanguage ||
							pre.properties["data-language"] ||
							"text",
					);
					frame.properties["data-reader-language"] = language;
					pre.properties.tabIndex = 0;
					pre.properties.role = "region";
					pre.properties.ariaLabel = `${language} code`;

					const caption = select("figcaption.header", frame);
					if (!caption) continue;
					// Preserve Expressive Code's filename or terminal caption when it has one.
					if (!select(".title", caption)) {
						caption.children.push(
							h(
								"span.reader-source-label",
								{ lang: "en", dataPagefindIgnore: true },
								`${language} / Source`,
							),
						);
					}
					caption.children.push(
						h(
							"span.reader-scroll-hint",
							{ ariaHidden: "true", dataPagefindIgnore: true },
							"↔ Scroll",
						),
					);
				}
			},
		},
	});
}
