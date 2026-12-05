import { readFileSync } from "node:fs";
import { join } from "node:path";

/**
 * iOS Safari zooms into a field whose text is under 16px. The modal sets its
 * sizes inline, so the source is where a smaller one would come back.
 */
const source = readFileSync(join(__dirname, "CavosAuthModal.tsx"), "utf8");
const MIN_PX = 16;

function px(value: string): number {
  const match = /^(\d+(?:\.\d+)?)px$/.exec(value);
  if (!match) throw new Error(`not a pixel size: ${value}`);
  return Number(match[1]);
}

describe("auth modal fields", () => {
  const inputFontSize = /const INPUT_FONT_SIZE = '([^']+)'/.exec(source)?.[1];
  const fields = source.match(/<(?:input|textarea|select)\b[\s\S]*?\/>/g) ?? [];

  it("has a shared field size of at least 16px", () => {
    expect(px(inputFontSize!)).toBeGreaterThanOrEqual(MIN_PX);
  });

  it("finds the modal's fields", () => {
    expect(fields.length).toBeGreaterThanOrEqual(3);
  });

  it.each(fields.map((field, index) => [index, field] as const))("field %i is not under 16px", (_index, field) => {
    const sizes = [...field.matchAll(/fontSize:\s*([^,}\s]+)/g)].map((match) => match[1]);
    expect(sizes).toHaveLength(1);
    const [size] = sizes;
    if (size === "INPUT_FONT_SIZE") return;
    expect(px(size.replace(/['"]/g, ""))).toBeGreaterThanOrEqual(MIN_PX);
  });

  it("falls back to 16px for a field with no size of its own", () => {
    expect(source).toMatch(
      /\.cavos-root input, \.cavos-root textarea, \.cavos-root select \{\s*font-size: max\(\$\{INPUT_FONT_SIZE\}, 1em\);/,
    );
  });
});
