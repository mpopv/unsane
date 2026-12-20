# HTML fragment conformance

Unsane reads a fragment from the HTML data state. The table gives the scope of
each check. The results do not establish full HTML document conformance.

| Feature                                                 | Behavior                                                                                                | Evidence                                                                                                            |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Text, tag names and attributes                          | Read start tags, end tags, text, and quoted and unquoted values. Keep the first attribute of each name. | [Token and DOM tests](html5lib.ts)                                                                                  |
| Character references                                    | Decode numeric and named references in their text or attribute context. Keep unknown names as text.     | [Entity tests](../../src/utils/htmlEntities.test.ts) and the 4,210 named reference cases below                      |
| Comments and document types                             | Discard the tokens. Check the text and tags that remain.                                                | [Token and DOM tests](html5lib.ts)                                                                                  |
| Open elements                                           | Close unclosed elements and repair common errors in paragraphs, headings, lists and tables.             | [Fragment tests](../../src/sanitizer/htmlSanitizer.malformed.test.ts) and [browser tests](../browser/content.pw.ts) |
| Raw text and foreign elements                           | Discard excluded elements and their content.                                                            | [Content removal tests](../../src/sanitizer/rawText.test.ts)                                                        |
| Full documents, XML, parser errors and source positions | Outside the fragment API.                                                                               | No conformance claim                                                                                                |

## Pinned test results

Run `npm run test:html5lib` to print the current counts. Both this command
and `npm test` check the counts and the exact results of known differences
against [the reviewed results](html5lib-expectations.json). Neither command
requires a network connection.

The [input file](html5lib-applicable.json) covers all 14 tokenizer files at
[html5lib revision 224991e](https://github.com/html5lib/html5lib-tests/tree/224991ec10db04f056a89eed8b0bd8695fd2950e/tokenizer).
Each row has the original record number, input and expected tokens.
Record numbers start at 1 in each file.

| Upstream file           |    Total | Data state | Omission only | Token differences | DOM excluded | DOM differences |
| ----------------------- | -------: | ---------: | ------------: | ----------------: | -----------: | --------------: |
| contentModelFlags       |       14 |          0 |             0 |                 0 |            0 |               0 |
| domjs                   |       43 |          8 |             6 |                 0 |            0 |               0 |
| entities                |       80 |         80 |             0 |                 0 |            0 |              10 |
| escapeFlag              |        5 |          0 |             0 |                 0 |            0 |               0 |
| namedEntities           |     4210 |       4210 |             0 |                 0 |            0 |               0 |
| numericEntities         |      336 |        336 |             0 |                 0 |            0 |              28 |
| pendingSpecChanges      |        1 |          1 |             1 |                 0 |            0 |               0 |
| test1                   |       69 |         56 |            22 |                 0 |            1 |               0 |
| test2                   |       45 |         45 |            15 |                 0 |            3 |               0 |
| test3                   |     1590 |       1541 |          1095 |                 0 |          102 |              14 |
| test4                   |       85 |         85 |            13 |                 0 |           10 |               0 |
| unicodeChars            |      323 |        323 |             0 |                 0 |            0 |              28 |
| unicodeCharsProblematic |        5 |          5 |             0 |                 0 |            0 |               0 |
| xmlViolation            |        4 |          0 |             0 |                 0 |            0 |               0 |
| **Total**               | **6810** |   **6690** |      **1152** |             **0** |      **116** |          **80** |

The test counts each upstream record once. It includes every record that can
start in the HTML data state. Of the other 120 records, 116 require another
start state and four require XML rules.

### Token comparison

The test compares text and tag tokens before the policy runs. It decodes
character references, keeps the first attribute of each name, and joins
adjacent text. It removes comments and document types from the reference.
For 1,152 inputs, the check only verifies that the parser emits no content.

All 6,690 results match. The tests require zero token differences. The
[tokenizer tests](../../src/sanitizer/tokenizer.test.ts) cover the 11 cases
that differed in version 0.3.0.

| Records                              | Count | Correction                                                                            |
| ------------------------------------ | ----: | ------------------------------------------------------------------------------------- |
| `test1` 68                           |     1 | Report the `plaintext` start tag and the text `foobar` before filtering.              |
| `test3` 1200                         |     1 | Replace U+0000 with U+FFFD in the tag name.                                           |
| `test3` 1209, 1242, 1251, 1362, 1505 |     5 | Replace U+0000 with U+FFFD in attribute names.                                        |
| `test3` 1303, 1314, 1351, 1436       |     4 | Replace U+0000 with U+FFFD in attribute values. Record the source NUL for the policy. |

The [HTML tokenizer](https://html.spec.whatwg.org/multipage/parsing.html#tag-name-state)
handles NUL differently in text. It emits U+0000 in the data state.
The [tree builder](https://html.spec.whatwg.org/multipage/parsing.html#parsing-main-inbody)
controls the switch to plain text. A browser reads everything after
`<plaintext>` as text, including a literal `</plaintext>`. Unsane discards
the element and that text.

### Fragment comparison

The test builds a reference fragment from the expected tokens. It uses
JSDOM to compare this fragment with the sanitized fragment. The comparison
checks the DOM tree, including text and attribute values. Attribute order
does not affect the result.

The test omits 116 DOM checks for unsupported names or `plaintext`. It still
checks their tokens. Of the 6,574 DOM comparisons, 6,494 match. The other 80
are intentional. The reference keeps control characters that Unsane filters.
The [browser tests](../browser/control-policy.pw.ts) check all 80 original
fragments and their sanitized output in Chromium, Firefox and WebKit.

| Records                                                | Count | Reason for the difference                                                                          |
| ------------------------------------------------------ | ----: | -------------------------------------------------------------------------------------------------- |
| `unicodeChars` 1–28                                    |    28 | Remove literal U+0001–0008, U+000B, U+000E–001F and U+007F from text.                              |
| `numericEntities` 11–38                                |    28 | Remove the same characters after decoding hexadecimal references.                                  |
| `entities` 16, 28, 30, 31, 44, 46, 58, 60, 61, 74      |    10 | Remove U+0081, U+008D, U+008F, U+0090 and U+009D after decoding decimal or hexadecimal references. |
| `test3` 7, 73                                          |     2 | Remove a vertical tab. Keep the preceding `<` in record 73 as text.                                |
| `test3` 1303, 1314, 1351, 1436                         |     4 | Drop the attribute because its value contained a raw NUL. The browser keeps U+FFFD.                |
| `test3` 1304, 1307, 1310, 1317, 1354, 1437, 1440, 1443 |     8 | Drop the attribute because its value contains U+0008, U+000B or U+001F.                            |

The [text filter](../../src/utils/htmlEntities.ts) removes only the control
in these 68 text cases. It keeps HTML whitespace. The
[attribute policy](../../src/sanitizer/policy.ts) rejects the entire value
in the other 12 cases. Removing only a control could join two parts of a
value. A later duplicate cannot replace a rejected attribute.

The four raw NUL attribute cases occurred in both comparisons in version
0.3.0. Their tokens now match. Their sanitized output stays the same.
A literal U+FFFD or a numeric reference such as `&#0;` does not set the
source NUL flag.

## Update the input

1. Check the upstream commit and file list in
   [the update script](../../scripts/update-html5lib-corpus.mjs).
2. Run `npm run test:update-html5lib` to download the inputs and their
   [license](html5lib-LICENSE.txt). This step leaves the reviewed results intact.
3. Run `npm run test:html5lib`. Investigate each difference by file and record
   number. Fix parser errors and add small regression tests.
4. If the scope or an intentional rule changes, update the reviewed results
   and this table. Run `npm test`.
