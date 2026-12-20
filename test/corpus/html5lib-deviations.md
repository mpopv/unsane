# HTML fragment conformance

The public sanitizer starts in the HTML data state. The internal tokenizer
also accepts the other five start states in the html5lib tests. These tests
cover fragment parsing. They do not establish full HTML document conformance.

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

| Upstream file           |  Records | Data and DOM checks | Additional state checks | Omission only in data | XML records | DOM differences |
| ----------------------- | -------: | ------------------: | ----------------------: | --------------------: | ----------: | --------------: |
| contentModelFlags       |       14 |                   0 |                      24 |                     0 |           0 |               0 |
| domjs                   |       43 |                   8 |                      51 |                     6 |           0 |               0 |
| entities                |       80 |                  80 |                       0 |                     0 |           0 |              10 |
| escapeFlag              |        5 |                   0 |                       9 |                     0 |           0 |               0 |
| namedEntities           |     4210 |                4210 |                       0 |                     0 |           0 |               0 |
| numericEntities         |      336 |                 336 |                       0 |                     0 |           0 |              28 |
| pendingSpecChanges      |        1 |                   1 |                       0 |                     1 |           0 |               0 |
| test1                   |       69 |                  56 |                      13 |                    22 |           0 |               1 |
| test2                   |       45 |                  45 |                       0 |                    15 |           0 |               3 |
| test3                   |     1590 |                1541 |                     245 |                  1095 |           0 |             116 |
| test4                   |       85 |                  85 |                       0 |                    13 |           0 |              10 |
| unicodeChars            |      323 |                 323 |                       0 |                     0 |           0 |              28 |
| unicodeCharsProblematic |        5 |                   5 |                       0 |                     0 |           0 |               0 |
| xmlViolation            |        4 |                   0 |                       0 |                     0 |           4 |               0 |
| **Total**               | **6810** |            **6690** |                 **342** |              **1152** |       **4** |         **196** |

The 6,810 records include 6,806 HTML records and four XML records. Each
HTML record runs once for each start state that the upstream file specifies.
Of the 166 records with additional states, 50 also run in the data state.
The other 116 were outside the scope of version 0.3.1.

### Token comparison

All 7,032 HTML token checks pass. Each check compares text and tag tokens
before the policy runs. The test joins adjacent text tokens and keeps the
first value of each attribute. It omits comments and document types from
the reference. In 1,152 data-state cases, the check only verifies that the
parser emits no content. The tests do not check parse error locations.

| Start state   | Checks | What the tokenizer reads                                  |
| ------------- | -----: | --------------------------------------------------------- |
| Data          |  6,690 | Text, character references and HTML markup.               |
| RCDATA        |     74 | Text and character references up to the matching end tag. |
| RAWTEXT       |     71 | Literal text up to the matching end tag.                  |
| Script data   |     89 | Script text, including escaped and double-escaped text.   |
| PLAINTEXT     |     52 | Text through the end of the input.                        |
| CDATA section |     56 | Literal text up to `]]>` or the end of the input.         |

The [test input](html5lib-applicable.json) keeps the last start tag when
the upstream record specifies one. Only an appropriate end tag can end
RCDATA, RAWTEXT or script data. The tokenizer then resumes in the data
state. It replaces NUL with U+FFFD in these three states and PLAINTEXT.
It keeps NUL in data and CDATA. See the
[HTML tokenizer rules](https://html.spec.whatwg.org/multipage/parsing.html#tokenization).

The [browser tests](../browser/text-contexts.pw.ts) put each additional
case inside an HTML element. For a synthetic last tag, they use the name
of the actual element. They run each CDATA case in both SVG and MathML.
This gives 398 fragments in each browser. The tests remove the excluded
elements from the browser DOM and compare what remains with the sanitized
output. They also check quoted attributes, script escapes and nested SVG
and MathML elements. Unsane reads comments and quoted attributes before
it checks for a CDATA section. It discards foreign content and tracks
the depth of the outer element name. It does not build a namespace tree.

An end tag can occur as text. For example, in
`<script><!--<script></script><b>hidden</b>--></script>tail`, the first
`</script>` ends the double escape. The second one ends the element.
Unsane returns `tail`.

### XML inputs

The four `xmlViolation` records specify optional conversions for an XML
information set. Unsane emits HTML. The [HTML regression tests](../../src/sanitizer/htmlSanitizer.html5lib.test.ts)
use all four inputs and check the following results separately.

| Record | HTML behavior                                                                       |
| ------ | ----------------------------------------------------------------------------------- |
| 1      | Keep U+FFFF in text.                                                                |
| 2      | Keep a form feed in text.                                                           |
| 3      | Discard the comment that contains two consecutive hyphens.                          |
| 4      | Treat a form feed between attributes as whitespace. Keep both permitted attributes. |

### Earlier token corrections

The [tokenizer tests](../../src/sanitizer/tokenizer.test.ts) cover the 11 cases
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

All 6,690 data-state records have DOM checks. In 6,494 cases the sanitized
DOM matches the unfiltered reference. In the other 196 cases the policy
changes the DOM. The tests check the exact output for each change.

#### Previously excluded fragments

Version 0.3.1 omitted 116 DOM checks. The tests now read each original
fragment with the HTML parser. They build a filtered reference from the
upstream tokens and compare the result with the sanitized DOM. This avoids
writing unsupported names back into HTML or adding them to the policy.

| Records                                | Count | Reason for the difference                                                                |
| -------------------------------------- | ----: | ---------------------------------------------------------------------------------------- |
| `test2` (1), `test3` (18), `test4` (1) |    20 | Remove tags with unsupported names. Examples include `a<b`, `a-` and `a?`.               |
| `test2` (2), `test3` (84), `test4` (9) |    95 | Remove attributes with unsupported names. Keep the element and each permitted attribute. |
| `test1` 68                             |     1 | Remove `<plaintext>` and all subsequent text.                                            |

The [name tests](../browser/fragment-names.pw.ts) check the original DOM
against the upstream tokens in Chromium, Firefox and WebKit. In 37 of
the 95 attribute cases, the same element has a permitted attribute.
For example, `<a a !>` gives `<a a></a>` when the policy permits `a` as
an element and an attribute. The public name rules stay the same.

#### Control characters

The 80 cases from version 0.3.1 keep their original expected results.
The [control tests](../browser/control-policy.pw.ts) check the original
and sanitized DOM in the same three browsers.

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
   and these tables. Run `npm test` and `npm run test:browser`.
