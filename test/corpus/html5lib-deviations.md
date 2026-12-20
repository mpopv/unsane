# html5lib tokenizer corpus scope

Unsane runs selected [html5lib tokenizer tests](https://github.com/html5lib/html5lib-tests)
from a local file. The file identifies the upstream commit. Each test
includes its source file, description, input, and expected tokens.

To update the file, run these commands.

```sh
npm run test:update-html5lib
npx prettier --write test/corpus/html5lib-applicable.json
```

The test uses JSDOM to parse two HTML fragments. It builds one fragment from
the expected tokens. Unsane produces the other fragment from the input.
The test compares the HTML that JSDOM returns for each fragment.

The attribute tests include spaces before and after `=` with a missing value.
The upstream cases do not include a space before `=` with a nonempty value.
Use a separate regression test for links such as `<a href = "/docs">Read</a>`.

Use these rules to select tests.

- Start in the default HTML data state.
- Use HTML fragments. Exclude full documents, SVG, MathML, and CDATA.
- Use supported tag names and inert attributes. Exclude names that contain
  `<` or `=` and cases that emit `</` as text.

This comparison does not check parse errors, source locations, or the exact
spelling of the output. Separate browser tests and regression tests check
the security rules.

If you find a difference that affects security, add the smallest example
to the regression tests. After you fix the problem, add the upstream case
to `scripts/update-html5lib-corpus.mjs` and update the local file.
