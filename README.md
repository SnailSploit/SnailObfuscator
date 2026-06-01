# 🐌 SnailObfuscator 

<p align="center">
  <img src="assets/banner.png" alt="SnailObfuscator Banner" width="100%">
</p>

[![tests](https://github.com/SnailSploit/SnailObfuscator/actions/workflows/test.yml/badge.svg)](https://github.com/SnailSploit/SnailObfuscator/actions/workflows/test.yml)

**Multi-language code obfuscation engine by [SnailSploit](https://snailsploit.com)**

AST-based Python • Token-based JS/Go/C/C++/C#/Java/asm • Polymorphic bytecode VM • Zero dependencies • Single file

---

## Architecture

SnailObfuscator uses structurally-aware engines instead of regex string hacking:

| Language | Engine | Guarantee |
|----------|--------|-----------|
| Python | `ast.NodeTransformer` + bytecode VM | Syntactically valid output via `ast.unparse()`; virtualized functions execute on a polymorphic stack VM |
| JavaScript | Token-based lexer | Strings and comments are never mangled |
| Go | Token-based lexer | Strings and comments are never mangled |
| C / C++ / C# / Java | Token-based lexer with conservative declaration heuristic | Output still compiles; only identifiers we can prove are user-declared get mangled |
| Assembly (NASM) | Token-based lexer | Mangles local labels (`.L`, `_local`), preserves mnemonics and registers |

**Why this matters:** Regex-based obfuscators break on edge cases like `"class Foo: # not a comment"` (parsed as code), `myself_score` (partially matched by `self.` replacement), or `print("nested \"quotes\" are hard")` (string boundary confusion). SnailObfuscator's AST/tokenizer approach is structurally immune to all of these.

**Why the VM matters:** Name mangling and string encoding can be reversed by anyone with `strings` + a regex. Virtualization lifts a function's logic into a custom bytecode that runs on an interpreter embedded in the output — reverse engineers must reconstruct the entire instruction set from the dispatch table before they can read what the code does. The instruction set is re-randomised on every build, so two obfuscation runs over the same input produce genuinely different VMs.

## Install

No runtime dependencies. Requires Python 3.9+.

```bash
# pip install (provides a `snailobfuscator` console script)
pip install git+https://github.com/SnailSploit/SnailObfuscator.git

# Or download the single file
curl -O https://raw.githubusercontent.com/SnailSploit/SnailObfuscator/main/snailobfuscator.py

# Or clone
git clone https://github.com/SnailSploit/SnailObfuscator.git
```

After `pip install`, the CLI is available as `snailobfuscator` directly. The single-file `snailobfuscator.py` also remains zero-dependency for drop-in use.

## Quick Start

```bash
# Obfuscate a Python file with the medium preset
python3 snailobfuscator.py -i script.py -o out.py --preset medium

# Maximum-strength Python (includes bytecode VM) + verify equivalence
python3 snailobfuscator.py -i app.py --preset paranoid --metrics --verify

# Obfuscate a C program — output still compiles with gcc
python3 snailobfuscator.py -i portscanner.c --preset medium
gcc -o portscanner.obf portscanner.obf.c

# Obfuscate a JS file with heavy preset
python3 snailobfuscator.py -i app.js --preset heavy

# Batch process a directory (picks up .py/.js/.go/.c/.cpp/.cs/.java/.asm)
python3 snailobfuscator.py -d ./src -o ./dist --preset paranoid -r

# Watch mode (auto-obfuscate on file changes)
python3 snailobfuscator.py -d ./src -o ./dist --preset heavy --watch

# Pipe from stdin
cat script.py | python3 snailobfuscator.py --lang python --preset light -q

# Reproducible (non-polymorphic) output with seed
python3 snailobfuscator.py -i script.py --preset heavy --seed 42
```

## Presets

| Preset | Techniques | Use Case |
|--------|-----------|----------|
| `light` | Name mangling, comment stripping | Quick anonymization |
| `medium` | + string encoding, dead code (20%) | General distribution |
| `heavy` | + integer encoding, anti-debug, MBA, opaque predicates | Commercial protection |
| `paranoid` | + string array, homoglyphs, control-flow flattening, **bytecode VM** | Maximum obfuscation |
| `fortress` | Everything maxed + compression | Single-line output blob |

## Techniques (9)

### Name Mangling (`--mangle`)

Renames user-defined variables, functions, and classes. Four styles:

| Style | Example | Flag |
|-------|---------|------|
| Hex | `_0x001a` | `--name-style hex` |
| IL | `_IlI1lIl1` | `--name-style il` |
| OO | `_O0oO0O0o` | `--name-style oo` |
| Homoglyph | `_αеσρε1` (Cyrillic/Greek lookalikes) | `--name-style homoglyph` |

**Safety features:**
- Imports are never mangled (`visit_Import` / `visit_ImportFrom` add all imported names to the reserved set)
- Built-in methods like `list.count()` are never mangled (attribute mangling is scoped to class-defined methods and `self.X` assignments only)
- Reserved words and dunder methods are always preserved

### String Encoding (`--encode-strings`)

Encodes string literals. Five methods:

| Method | Python Output | JS Output |
|--------|--------------|-----------|
| `b64` | `__import__("base64").b64decode("...").decode()` | `atob("...")` |
| `hex` | `bytes.fromhex("...").decode()` | `"\x68\x65\x6c..."` |
| `chr` | `"".join(chr(_c) for _c in [...])` | `String.fromCharCode(...)` |
| `xor` | `"".join(chr(_c^K) for _c in [...])` | `[...].map(c=>String.fromCharCode(c^K)).join("")` |
| `random` | Randomly picks from above | Randomly picks from above |

### Integer Encoding (`--encode-integers`)

Transforms integer literals (≥2) into equivalent expressions:
- `42` → `(42 + 587) - 587`
- `42` → `(5 << 3) + 2`
- `42` → `(6 * 7) + 0`

### Dead Code Injection (`--dead-code`)

Inserts unreachable code blocks. In Python, dead code is generated as **AST nodes** and inserted into `node.body` lists — indentation errors are structurally impossible.

```bash
--dead-code --dead-density 0.5  # 50% injection probability per function
```

### Opaque Predicates (`--opaque-predicates`)

Replaces simple false conditions in dead code with mathematically complex expressions that always evaluate to false:
- `42**2+1==0`
- `(73&1)+((73>>1)&1)>3`

### MBA Encoding (`--mba`)

Mixed Boolean-Arithmetic encoding on Add/Sub operations between variables:
- `a + b` → `(a & b) * 2 + (a ^ b)`
- `a - b` → `(a ^ b) - 2 * (~a & b)`

### String Array Extraction (`--string-array`)

Extracts all string literals into a rotated array with accessor function:

```python
_sArr = ["world", "hello"]  # rotated
def _sRot(i): return _sArr[(i + 1) % 2]
print(_sRot(0))  # "hello"
```

### Anti-Debug (`--anti-debug`)

Injects runtime detection for debuggers:
- **Python:** Checks `sys.gettrace()`, disables `dis.dis()`
- **JavaScript:** Traps `debugger` statements via `Function.prototype.constructor` override
- **C / C++ (Linux):** GCC `__attribute__((constructor))` calls `ptrace(PTRACE_TRACEME)` before `main()`; exits with code 1 if the process is already being traced (gdb/strace attach). Verified by the test suite.

### Compression (`--compress`)

Wraps entire output in a self-extracting compressed payload:
- **Python:** `import zlib,base64;exec(zlib.decompress(base64.b64decode("...")).decode())`
- **JavaScript:** `eval(atob("..."))`

### Bytecode VM (`--virtualize`) — Python only

Compiles eligible Python functions into a custom **stack-based bytecode** and emits a minimal interpreter that executes it. The opcode numbering is randomly permuted on every build, so the same function compiled twice produces two structurally different bytecode programs running on two structurally different VMs.

```python
# before
def factorial(n):
    if n == 0: return 1
    return n * factorial(n - 1)

# after --virtualize
def factorial(n):
    return _vm_7bd0c8(_BC_7a805f17, _K_7a805f17, [n], globals())
```

The `_BC_*` array is the bytecode (a list of `(opcode, arg)` tuples) and `_K_*` is the constant pool — neither resembles the original control flow under any static analysis.

**Eligible functions:** top-level `def` whose body contains only assignments, augmented assignments, `if`/`while`, `for var in range(...)` (any of the 1/2/3-arg forms — lowered to a while at compile time), `return`, arithmetic, comparisons, boolean ops, and function calls. Functions using `try`/`with`/`yield`/comprehensions/decorators/`*args`/classes are left as regular obfuscated source.

### Obfuscation metrics (`--metrics`, `--metrics-json`)

`--metrics` prints quantitative metrics after each file:

```
lines:                  22 -> 80
bytes:                  375 -> 3551  (9.47x)
shannon entropy:        4.275 -> 4.707  (Δ +0.432)
unique identifiers:     19 -> 64
avg identifier length:  5.58 -> 4.27
identifier transform:   42.1%
obfuscation score:      56/100
```

`--metrics-json` emits the same data as one JSON object per file on stdout (and implies `--quiet` so the output is pipe-clean):

```bash
$ snailobfuscator -i app.py -o app.obf.py --preset heavy --metrics-json | jq .obfuscation_score
56

# Gate CI on a minimum score
snailobfuscator -i app.py -o app.obf.py --preset paranoid --metrics-json \
    | jq -e '.obfuscation_score >= 50'
```

The score is a 0-100 heuristic combining identifier transformation rate, entropy delta, size growth, and the presence of advanced techniques (string encoding, VM, compression). It's a signal, not a guarantee.

### Behavioral verification (`--verify`)

Runs the original and obfuscated programs and compares stdout + exit code. If they differ, the obfuscation is reported as broken — useful in CI to catch regressions before shipping. Supported for Python, JavaScript, and Go.

## Syntax Converter (Experimental)

> ⚠️ **This is NOT a real transpiler.** It performs best-effort structural mapping for common patterns. Complex code will likely need manual correction.

```bash
# Python → JavaScript
python3 snailobfuscator.py -i script.py --target javascript --preset medium

# JavaScript → Python
python3 snailobfuscator.py -i app.js --target python --preset light

# Python → Go
python3 snailobfuscator.py -i script.py --target go --preset light
```

Supported conversions: `def`↔`function`, `self.`↔`this.`, f-strings↔template literals, `for in`↔`for of`, class syntax, basic control flow.

## CLI Reference

```
usage: snailobfuscator [-h] [-i INPUT] [-d DIR] [-o OUTPUT] [-r]
                       [-l {python,javascript,go,c,cpp,csharp,java,assembly}]
                       [--target {python,javascript,go,c,cpp,csharp,java,assembly}]
                       [-p {light,medium,heavy,paranoid,fortress}]
                       [--mangle] [--no-mangle]
                       [--name-style {hex,il,oo,homoglyph}]
                       [--encode-strings] [--no-encode-strings]
                       [--string-method {random,b64,hex,chr,xor}]
                       [--encode-integers] [--dead-code]
                       [--dead-density FLOAT] [--opaque-predicates]
                       [--mba] [--string-array] [--control-flow-flatten]
                       [--virtualize] [--anti-debug] [--compress]
                       [--strip-comments] [--strip-docstrings]
                       [--seed INT]
                       [-w] [-q] [--metrics] [--verify]
```

### Input / output

| Flag | Description |
|------|-------------|
| `-i` / `--input` | Input file (or read from stdin if omitted) |
| `-d` / `--dir` | Input directory (batch mode) |
| `-o` / `--output` | Output file or directory |
| `-r` / `--recursive` | Recurse into subdirectories (batch mode) |

### Language

| Flag | Description |
|------|-------------|
| `-l` / `--lang` | Source language (auto-detected from `.py`/`.js`/`.go`/`.c`/`.cpp`/`.cs`/`.java`/`.asm`) |
| `--target` | Syntax-convert to target language before obfuscating (experimental) |
| `-p` / `--preset` | Obfuscation preset (default: `medium`) |

### Techniques

| Flag | Description |
|------|-------------|
| `--mangle` / `--no-mangle` | Enable or disable identifier mangling |
| `--name-style {hex,il,oo,homoglyph}` | Style for mangled names |
| `--encode-strings` / `--no-encode-strings` | Encode string literals |
| `--string-method {random,b64,hex,chr,xor}` | String encoding method |
| `--encode-integers` | Transform integer literals into arithmetic expressions |
| `--dead-code` | Inject unreachable code blocks |
| `--dead-density FLOAT` | Dead-code injection probability per insertion point (0.0–1.0) |
| `--opaque-predicates` | Use mathematically-complex always-false conditions for dead code |
| `--mba` | Mixed Boolean-Arithmetic encoding on +/- between variables (Python) |
| `--string-array` | Extract all strings into a rotated array with accessor (Python) |
| `--control-flow-flatten` | Flatten function bodies into a state-machine while-loop (Python) |
| `--virtualize` | Compile eligible Python functions to a polymorphic bytecode VM |
| `--anti-debug` | Inject runtime debugger detection (Python/JS) |
| `--compress` | Wrap output in a self-extracting compressed payload (Python/JS) |
| `--strip-comments` | Remove comments from the output |
| `--strip-docstrings` | Remove docstrings from the output (Python) |
| `--seed INT` | Seed RNG for reproducible (non-polymorphic) output |

### Modes

| Flag | Description |
|------|-------------|
| `-w` / `--watch` | Re-obfuscate automatically on file changes |
| `-q` / `--quiet` | Suppress banner and progress output |
| `--metrics` | Print obfuscation metrics (entropy, score, identifier transform rate) |
| `--verify` | Run original + obfuscated, compare stdout/exit code (py/js/go) |

## Examples

```bash
# Custom technique combo
python3 snailobfuscator.py -i app.py --mangle --name-style homoglyph \
    --encode-strings --string-method xor --mba --dead-code --dead-density 0.6

# Virtualize Python functions only (no other transforms)
python3 snailobfuscator.py -i math.py --virtualize --no-encode-strings

# C with metrics + a behavioral check (need gcc on PATH; verify limited to py/js/go)
python3 snailobfuscator.py -i hello.c --preset medium --metrics

# Batch a polyglot tree with watch
python3 snailobfuscator.py -d ./src -o ./dist --preset heavy -r --watch

# Quiet mode for CI/CD pipelines, with a verify gate
python3 snailobfuscator.py -i main.py -o main.obf.py --preset paranoid --verify -q

# Cross-compile and obfuscate
python3 snailobfuscator.py -i server.py --target javascript --preset heavy -o server.obf.js
```

## Design Decisions

**Why AST for Python?**
Python's `ast` module is in the standard library and guarantees syntactically valid output via `ast.unparse()`. Every transformation (name mangling, string encoding, integer encoding, dead code injection, MBA encoding) operates on AST nodes. It is structurally impossible to generate mismatched parentheses, indentation errors, or accidentally mangle identifiers inside string literals.

**Why a tokenizer for JS/Go/C/C++/C#/Java?**
Without depending on a full parser for each language, a context-aware tokenizer is enough to safely mangle identifiers, encode strings, and inject dead code. The tokenizer splits source into typed tokens (`STRING`, `COMMENT`, `NAME`, `NUMBER`, etc.) and transformations only operate on the correct token type. For C-family languages we use a conservative declaration heuristic — only NAMEs preceded by a known type/qualifier keyword AND followed by `(`/`;`/`=`/`,`/`[`/`<` get mangled — so the output is guaranteed to compile. NAMEs at member-access positions (preceded by `.` or `->`) are never mangled, so `struct { int fd; } x = { .fd = 1 }` and JS property access don't get broken.

**Why not mangle all attributes?**
Python lacks static type information at the source level. If a user defines `count = 0` and also calls `my_list.count(1)`, a naive attribute mangler would rename both — breaking the built-in method call. SnailObfuscator scopes attribute mangling to methods defined inside user classes and `self.X` assignments only.

**Why the bytecode VM (Python)?**
Name mangling, string encoding, and dead code can all be undone by anyone with `strings`, a Python decompiler, or a careful regex. A virtualized function is harder to reverse: the reader has to reconstruct the entire instruction set from the dispatch table before they understand what the code does. Because opcode numbers are randomly permuted on every build, the VM is also polymorphic — two builds of the same source aren't even byte-similar in the dispatch table.

**Why are homoglyph names NFKC-normalised?**
Python normalises identifiers at parse time using NFKC, but does not normalise string literals. If the mangler emits `_ϲ…` (U+03F2), the parsed identifier becomes `_ς…` (U+03C2) but the literal `'_ϲ…'` does not — so a `globals()` lookup keyed on the string would fail. The homoglyph table is curated to only contain NFKC-stable characters, and the VM patches LOAD_GLOBAL constants through `unicodedata.normalize("NFKC", ...)` as belt-and-braces.

**Why keep the syntax converter?**
It's explicitly marked experimental and renamed from "transpiler" to set correct expectations. For simple scripts, it produces usable output. For complex code, it's a starting point that needs manual correction. Removing it entirely would remove a genuinely useful feature for the common case.

## Project Structure

```
snailobfuscator.py     # Single-file, zero-dependency CLI
├── ObfConfig          # @dataclass configuration
├── NameMangler        # 4-style name generation (homoglyphs are NFKC-stable)
├── Tokenizer          # Context-aware lexer (JS, Go, C-family, assembly)
├── PythonVM           # Stack-based bytecode VM with polymorphic opcode permutation
├── PythonObfuscator   # ast.NodeTransformer engine + virtualization
├── JSObfuscator       # Token-based JS engine
├── GoObfuscator       # Token-based Go engine
├── CFamilyObfuscator  # Token-based engine for C, C++, C#, Java
├── AsmObfuscator      # Token-based engine for assembly (local labels only)
├── Metrics            # Entropy, identifier transformation, obfuscation score
├── verify_equivalence # Runs original + obfuscated, diffs output
├── syntax_convert()   # Experimental cross-language conversion
├── obfuscate()        # Orchestrator / dispatch
└── main()             # CLI (argparse, batch, watch, stdin)
```

## Test suite

```bash
python3 -m unittest test_suite -v
```

16 cases covering:
- Python / JavaScript / Go preset round-trips
- C / C++ / Java compile-and-run with mangling assertions
- VM correctness for factorial recursion, while-loop fibonacci, `for ... in range(...)` with 1/2/3 args (including negative step), and unsupported-function passthrough
- Polymorphism (two runs differ; VMs have different opcode tables)
- Metrics shape (Python-readable) and `--metrics-json` schema (machine-readable)
- Behavioral verification via `verify_equivalence`
- C anti-debug fires when the binary runs under strace

The full suite runs on Python 3.9 / 3.10 / 3.11 / 3.12 / 3.13 via GitHub Actions (`.github/workflows/test.yml`).

## License

MIT

## Author

**Kai Aizen** ([@SnailSploit](https://snailsploit.com)) — GenAI Security Researcher

Built as a utility for security research, CTF challenges, and controlled red team engagements.

<!-- snailsploit-backlink:start -->

---

## 📚 Documentation & Author

This project's full writeup, methodology, and related research lives at:

**[https://snailsploit.com/tools](https://snailsploit.com/tools)**

Created by **Kai Aizen** — independent offensive security researcher.

[snailsploit.com](https://snailsploit.com) · [Research](https://snailsploit.com/research) · [Frameworks](https://snailsploit.com/frameworks) · [GitHub](https://github.com/SnailSploit) · [LinkedIn](https://linkedin.com/in/kaiaizen) · [ResearchGate](https://www.researchgate.net/profile/Kai-Aizen-2) · [X/Twitter](https://x.com/SnailSploit)

> *Same attack. Different substrate.*

<!-- snailsploit-backlink:end -->
