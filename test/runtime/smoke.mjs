import {
  createSanitizer,
  decode,
  encode,
  escape,
  sanitize,
} from "../../dist/index.js";

function check(actual, expected) {
  if (actual !== expected) {
    throw new Error(
      `Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}.`,
    );
  }
}

function checkLimit(run, expected) {
  try {
    run();
  } catch (error) {
    if (error instanceof RangeError && error.message.includes(expected)) return;
    throw error;
  }
  throw new Error(`Expected a RangeError with "${expected}".`);
}

// workerd calls the same test handler as the three command-line runtimes.
export default {
  test() {
    check(
      sanitize('<DIV><p data-x="x">Hi 👩‍🚀 <EM>there</div>'),
      "<div><p>Hi 👩‍🚀 <em>there</em></p></div>",
    );
    check(
      sanitize("<ul><li>First<li>Second</ul>"),
      "<ul><li>First</li><li>Second</li></ul>",
    );
    check(
      sanitize('<a href = "/docs?q=a&amp;b=2" target="_blank">Help</a>'),
      '<a href="/docs?q=a&amp;b=2" target="_blank" rel="noopener noreferrer">Help</a>',
    );
    check(
      sanitize('<a href="//example.com">Read</a><img alt="سلام 👩‍🚀">'),
      '<a>Read</a><img alt="سلام 👩‍🚀" />',
    );
    check(
      sanitize(
        '<img alt="x\0y" alt="later"><img alt="�&#0;"><plaintext>hidden',
      ),
      '<img /><img alt="��" />',
    );
    check(
      sanitize(
        '<script title="> </script>"><!--<script></script>hidden--></script><p>kept</p>',
      ),
      "<p>kept</p>",
    );
    check(sanitize("<svg><![CDATA[</svg>hidden]]></svg>tail"), "tail");
    check(
      sanitize('<script>code</script><b onclick="do()">News</b>'),
      "<b>News</b>",
    );
    const inline = createSanitizer({ allowedTags: ["em"] });
    check(inline("<b>First</b> <em>second</em>"), "First <em>second</em>");
    check(inline("<em>last"), "<em>last</em>");
    check(decode("&#x1F680; &amp; &#128; &#0;"), "🚀 & € \uFFFD");
    check(decode("&NotEqualTilde; &Afr;"), "\u2242\u0338 𝔄");
    check(
      sanitize('<img alt="caf&eacute; &copy=1">&copy=1'),
      '<img alt="café &amp;copy=1" />©=1',
    );
    check(encode("🚀&", { encodeEverything: true }), "&#x1F680;&#x26;");
    check(escape("<a>&"), "&lt;a&gt;&amp;");

    checkLimit(() => sanitize("🚀", { maxInputLength: 1 }), "maxInputLength");
    checkLimit(() => sanitize("<div>".repeat(1_025)), "Too many open elements");
  },
};
