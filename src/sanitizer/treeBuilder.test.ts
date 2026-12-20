import { describe, expect, it } from "vitest";
import { JSDOM } from "jsdom";
import { compilePolicy } from "./policy.js";
import { createTreeBuilder } from "./treeBuilder.js";
import { sanitize } from "./htmlSanitizer.js";

describe("fragment tree builder", () => {
  it("filters tokens and closes open elements without reading HTML", () => {
    const tree = createTreeBuilder(compilePolicy());
    tree.startTag(
      "p",
      [
        ["class", "note", true],
        ["id", "skip", true],
      ],
      false,
    );
    tree.startTag("section", [], false);
    tree.text("2 < 3");
    tree.endTag("section");
    tree.startTag("div", [], false);
    tree.startTag("div", [], false);
    tree.endTag("div");
    tree.text("outer");
    tree.endTag("div");
    tree.startTag("div", [], false);
    tree.endTag("p");
    tree.text("tail");
    expect(tree.finish()).toBe(
      '<p class="note">2 &lt; 3</p><div><div></div>outer</div><div>tail</div>',
    );
  });

  it("treats an end tag for br as a line break when the policy permits br", () => {
    const body = new JSDOM().window.document.body;
    for (const endTag of ["</br>", "</BR/>", "</br class=ignored>"]) {
      const html = `one${endTag}two`;
      body.innerHTML = html;
      expect(body.innerHTML).toBe("one<br>two");
      expect(sanitize(html)).toBe("one<br />two");
      expect(sanitize(html, { allowedTags: [] })).toBe("onetwo");
    }
    expect(sanitize("one</hr>two")).toBe("onetwo");
  });
});
