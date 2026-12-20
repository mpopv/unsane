# Sanitizer benchmarks

Use Node.js 22 or later. Run the commands from the root of the repository.
Use the same computer and Node.js version for each comparison. Stop other
CPU-intensive tasks first.

```sh
npm ci
npm run benchmark
npm run benchmark:compare
```

`npm run benchmark` checks the minimum throughput for Unsane in CI.
`npm run benchmark:compare` compares Unsane, sanitize-html, and DOMPurify with
jsdom in Node.js. The comparison has no speed limits.

To save the five sample times for each test, run this command after the build.

```sh
node benchmarks/compare.mjs --json > comparison.json
```

## Method

Each combination of library and input runs in a separate Node.js process.
The processes run one at a time. Each process loads one sanitizer. Only
DOMPurify loads jsdom. It uses one window for all calls in the process.

The libraries use the same list of tags and attributes. The test inputs
use HTTPS and relative links. The URL rules of the libraries can differ
for other inputs. Before each test, the script checks the complete output
against an expected string. A difference stops the comparison.

| Input                | Task                                                     |
| -------------------- | -------------------------------------------------------- |
| Plain text           | Keep three short sentences.                              |
| Card                 | Keep a heading, formatted text, a class, and a link.     |
| References and links | Decode references and filter 64 paragraphs with links.   |
| Attributes           | Remove 40 data attributes and keep the link destination. |
| Discard scripts      | Remove 32 scripts and keep the final paragraph.          |
| Mismatched nesting   | Close 64 nested elements after unmatched end tags.       |

Each process runs one warm-up batch and five timed batches. The number of
calls per batch is the same for all three libraries for a given input.

- **Operations per second** uses the median batch time. Each operation reads
  one input string, sanitizes it, and reads the output length. The timer
  excludes startup and policy setup. Unsane uses `createSanitizer`.
  DOMPurify uses `setConfig`. Each call to sanitize-html uses the same options
  object.
- **Peak RSS** is the largest resident memory size of the process through
  the last batch. It includes Node.js, loaded modules, setup, and warm-up.
  The JSON report uses KiB. The table uses MiB.

Compare the results for each input separately. Plain text can skip HTML
parsing. DOMPurify uses a JavaScript DOM in these tests. Browser performance
can differ. Garbage collection and system load can change the results.
Repeat the test before you use small differences to make a decision.
These measurements do not establish safety or HTML conformance.
