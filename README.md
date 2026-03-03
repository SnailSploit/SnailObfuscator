<p align="center">
  <img src="assets/banner.svg" alt="SnailObfuscator v2.0" width="100%"/>
</p>

<p align="center">
  <a href="#"><img src="https://img.shields.io/badge/python-3.10+-1A1A2E?style=flat-square&logo=python&logoColor=00F0FF" alt="Python 3.10+"/></a>
  <a href="#"><img src="https://img.shields.io/badge/dependencies-zero-1A1A2E?style=flat-square&logoColor=00E676" alt="Zero Dependencies"/></a>
  <a href="#"><img src="https://img.shields.io/badge/languages-Python_·_JS_·_Go-1A1A2E?style=flat-square&logoColor=7C4DFF" alt="3 Languages"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-1A1A2E?style=flat-square&logoColor=FF3B3B" alt="MIT"/></a>
</p>

<br/>

> **One file. Zero dependencies. Nine obfuscation techniques across three languages with cross-compilation.**
>
> Write in Python, deliver obfuscated JavaScript. Or Go. Or keep it Python but make it unreadable. Your call.

<br/>

---

<br/>

## The Problem

You wrote a payload, a tool, a script. Now you need it obfuscated before delivery — and you don't want to install an entire toolchain, spin up Node, or fight with Java-based obfuscators that take longer to configure than the engagement itself.

SnailObfuscator is a single Python script. Drop it in, point it at code, get obfuscated output. It handles Python, JavaScript, and Go. It cross-compiles between them. It runs in batch mode, watch mode, or piped from stdin.

```bash
python snailobfuscator.py -i payload.py --preset heavy --target javascript -o payload.obf.js
```

```
  ┌─────────────────────────────────────┐
  │  🐌 SnailObfuscator v2.0 CLI       │
  │  Multi-language Obfuscation Engine  │
  │  9 techniques • 3 langs • xcompile │
  └─────────────────────────────────────┘

  Preset: heavy  Techniques: mangle_names, encode_strings, encode_integers,
  dead_code, strip_comments, strip_docstrings, anti_debug, opaque_predicates, mba_encoding
  Cross-compile → javascript

  ├─ payload.obf.js
  │  📏 42 → 127 lines  📦 1.2K → 4.8K  ⏱ 3.2ms  +300%
  │  ↗ Cross-compiled → javascript

  ✓ Done
```

<br/>

---

<br/>

## Quickstart

```bash
git clone https://github.com/snailsploit/snailobfuscator.git
cd snailobfuscator

# That's it. No pip install. No requirements.txt. Just run it.

python snailobfuscator.py -i script.py -o obfuscated.py            # default medium preset
python snailobfuscator.py -i app.js --preset heavy                  # heavy obfuscation
python snailobfuscator.py -i tool.py --preset paranoid --target js  # cross-compile + obfuscate
python snailobfuscator.py -d ./src -o ./dist --preset medium -r     # batch a directory
python snailobfuscator.py -d ./src --preset medium --watch          # auto-obfuscate on save
cat exploit.py | python snailobfuscator.py --preset fortress        # pipe from stdin
```

<br/>

---

<br/>

## 9 Techniques

<table>
<tr>
<td width="50%" valign="top">

### 🔤 Name Mangling
Renames all user-defined identifiers. Four styles:

| Style | Output | Effect |
|-------|--------|--------|
| `hex` | `_0x001a` | Clean, predictable |
| `il` | `_IlIl1ll1` | Visually hostile in monospace |
| `oo` | `_O0oOO00o` | Same energy, round characters |
| `homoglyph` | `_аорсі3` | Unicode lookalikes — breaks grep |

</td>
<td width="50%" valign="top">

### 🔐 String Encoding
Encodes string literals so they don't appear in plaintext. Methods:

| Method | Technique |
|--------|-----------|
| `b64` | Base64 decode at runtime |
| `hex` | Hex byte reconstruction |
| `chr` | Character code array join |
| `xor` | XOR with random key |

Set `--string-method random` to mix all four.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🔢 Integer Encoding
Replaces integer literals with equivalent arithmetic:

```
42 → (542-500)
42 → ((5<<3)+2)
42 → (7*6+0)
```

</td>
<td width="50%" valign="top">

### 🧮 MBA Encoding
Replaces `a + b` with mixed boolean-arithmetic equivalents:

```python
# Before
total = base + bonus

# After
total = ((base & bonus) * 2 + (base ^ bonus))
```

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 💀 Dead Code Injection
Injects unreachable code blocks with configurable density (0.0–1.0). Uses opaque predicates when enabled:

```python
if 42**2+1==0:     # always false
    _0x0a3f=23501   # never executes
```

</td>
<td width="50%" valign="top">

### 🔮 Opaque Predicates
Mathematically provable true/false conditions that resist static analysis:

```python
(x**2 + x) % 2 == 0   # always true
x * x >= 0             # always true
x**2 + 1 == 0          # always false
```

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 📦 String Array Extraction
Moves all string literals into a rotated array with accessor function. Strings no longer appear at their usage site:

```javascript
const _sArr = ["world", "hello"];
const _sRot = i => _sArr[(i+1)%2];
console.log(_sRot(0)); // "hello"
```

</td>
<td width="50%" valign="top">

### 🌀 Control Flow Flattening
Converts sequential function bodies into state-machine loops. Execution order is hidden behind a dispatcher:

```python
_state = 2
while True:
    if _state == 2:
        # originally line 1
        _state = 0
    elif _state == 0:
        # originally line 2
        break
```

</td>
</tr>
<tr>
<td colspan="2" align="center">

### 🛡️ Anti-Debug Injection
**Python:** Detects `sys.gettrace()` and neutralizes the `dis` module.<br/>
**JavaScript:** Hooks `Function.prototype.constructor` and runs periodic debugger traps.

</td>
</tr>
</table>

**Bonus layers:** Comment/docstring stripping · zlib+b64 compression wrapper (Python/JS) · Reproducible output via `--seed`

<br/>

---

<br/>

## Presets

Five profiles. Pick one, override anything.

```
light ──── medium ──── heavy ──── paranoid ──── fortress
  │           │          │           │             │
  │           │          │           │             └─ Everything + compression
  │           │          │           └─ + string array + CFF + homoglyphs
  │           │          └─ + int encoding + anti-debug + MBA + opaque
  │           └─ + string encoding + dead code (20%)
  └─ Name mangle + strip comments
```

| Preset | Size Overhead | Use Case |
|--------|:------------:|----------|
| **`light`** | ~10% | Strip identifiers and comments. Quick cleanup. |
| **`medium`** | ~40% | General purpose. Readable structure gone. |
| **`heavy`** | ~120% | Red team payloads, CTF challenges. |
| **`paranoid`** | ~250% | When you don't want it reversed this week. |
| **`fortress`** | Varies | Single `eval()` line. Nuclear option. |

```bash
# Start from heavy, disable anti-debug, add compression
python snailobfuscator.py -i payload.py --preset heavy --no-mangle --compress
```

<br/>

---

<br/>

## Cross-Compilation

Write in one language, deliver in another. The transpiler runs **before** obfuscation — output is both translated and obfuscated.

```
Python ──→ JavaScript     Python ──→ Go     JavaScript ──→ Python
```

| From → To | What Converts |
|-----------|---------------|
| **Python → JS** | Classes, functions, loops, f-strings → template literals, try/except → try/catch |
| **JS → Python** | Classes, arrow functions, template literals → f-strings, const/let/var removal |
| **Python → Go** | Functions, loops, print → fmt.Println, basic type mapping |

```bash
python snailobfuscator.py -i agent.py --preset paranoid --target javascript
python snailobfuscator.py -i utils.js --preset medium --target python
```

> The transpiler handles common patterns. Complex language-specific features (decorators, generators, goroutines) pass through as-is. Review output for production use.

<br/>

---

<br/>

## Before / After

### Python → `--preset heavy`

<table>
<tr><th>Input</th><th>Output</th></tr>
<tr>
<td>

```python
def calculate_score(player, bonus):
    base = player.level * 10
    total = base + bonus
    return total
```

</td>
<td>

```python
import sys as _s
if hasattr(_s,'gettrace') and _s.gettrace() is not None:
    _s.exit(1)
try:
    import dis as _d;_d.dis=lambda *a,**k:None
except Exception:
    pass

def _0x0001(_0x0002, _0x0003):
    _0x0004 = _0x0002.level * (((5<<1)+0))
    _0x0005 = ((_0x0004&_0x0003)*2+(_0x0004^_0x0003))
    if 42**2+1==0:
        _0x0006=lambda _0x0007:_0x0007^23501
    return _0x0005
```

</td>
</tr>
</table>

### Python → JavaScript → `--preset medium`

<table>
<tr><th>Input (Python)</th><th>Output (JavaScript, obfuscated)</th></tr>
<tr>
<td>

```python
def calculate_score(player, bonus):
    base = player.level * 10
    total = base + bonus
    return total
```

</td>
<td>

```javascript
// Transpiled from Python
function _0x0001(_0x0002, _0x0003) {
  const _0x0004 = _0x0002.level * 10;
  const _0x0005 = _0x0004 + _0x0003;
  if(379===4102){let _0x0009=41072;}
  return _0x0005;
}
```

</td>
</tr>
</table>

<br/>

---

<br/>

## Pipeline

Each stage is independently toggleable. Order matters.

```
                    ┌──────────────────────────────────────────────────┐
                    │            SnailObfuscator Pipeline              │
                    └──────────────────────────────────────────────────┘

Source ──→ Transpile ──→ Strip Comments ──→ Mangle Names ──→ Encode Strings
             │              / Docstrings                          │
             │                                                    ▼
             │          MBA Encode ◄── Encode Integers ◄──────────┘
             │              │
             │              ▼
             │     Flatten Control Flow ──→ Inject Dead Code ──→ String Array
             │                                                      │
             ▼                                                      ▼
         [if target     Anti-Debug Inject ──→ Compress ──→ ✅ Output
          language]
```

<br/>

---

<br/>

## Batch & Watch

**Batch** — process entire project trees:

```bash
python snailobfuscator.py -d ./src -o ./dist --preset medium       # flat
python snailobfuscator.py -d ./src -o ./dist --preset heavy -r     # recursive
python snailobfuscator.py -d ./src --lang javascript --preset heavy # filter by language
```

**Watch** — auto-obfuscate on file save:

```bash
python snailobfuscator.py -d ./src -o ./dist --preset medium --watch

  👁 Watching ./src for changes...
     Extensions: .py, .js, .go
     Press Ctrl+C to stop

  [14:32:07] ⚡ agent.py
  ├─ dist/agent.obf.py
  │  📏 89 → 214 lines  📦 3.1K → 8.4K  ⏱ 5.1ms  +171%
```

<br/>

---

<br/>

## Language Support Matrix

|  | Python | JavaScript | Go |
|--|:------:|:----------:|:--:|
| Name Mangling | ✅ | ✅ | ✅ |
| String Encoding | ✅ | ✅ | ✅ |
| Integer Encoding | ✅ | ✅ | ✅ |
| Dead Code | ✅ | ✅ | ✅ |
| Opaque Predicates | ✅ | ✅ | ✅ |
| MBA Encoding | ✅ | ✅ | ✅ |
| String Array | ✅ | ✅ | ✅ |
| Control Flow Flatten | ✅ | ✅ | — |
| Anti-Debug | ✅ | ✅ | — |
| Compression | ✅ | ✅ | — |

<br/>

---

<br/>

## Full CLI Reference

```
snailobfuscator [-h] [-i INPUT] [-d DIR] [-o OUTPUT] [-r]
                [-l {python,javascript,go}] [--target {python,javascript,go}]
                [-p {light,medium,heavy,paranoid,fortress}]
                [--mangle] [--no-mangle] [--name-style {hex,il,oo,homoglyph}]
                [--encode-strings] [--no-encode-strings]
                [--string-method {random,b64,hex,chr,xor}]
                [--encode-integers] [--dead-code] [--dead-density FLOAT]
                [--opaque-predicates] [--mba] [--string-array] [--flatten]
                [--anti-debug] [--compress] [--strip-comments] [--strip-docstrings]
                [--seed INT] [-w] [-q] [--json-stats]
```

<details>
<summary><b>All flags (click to expand)</b></summary>

<br/>

| Flag | Description |
|------|-------------|
| `-i, --input` | Input file path |
| `-d, --dir` | Input directory (batch mode) |
| `-o, --output` | Output file or directory |
| `-r, --recursive` | Recurse into subdirectories |
| `-l, --lang` | Source language (auto-detected from extension) |
| `--target` | Cross-compile target language |
| `-p, --preset` | Obfuscation preset: `light`, `medium`, `heavy`, `paranoid`, `fortress` |
| `--mangle` / `--no-mangle` | Toggle name mangling |
| `--name-style` | Mangling style: `hex`, `il`, `oo`, `homoglyph` |
| `--encode-strings` / `--no-encode-strings` | Toggle string encoding |
| `--string-method` | Encoding method: `random`, `b64`, `hex`, `chr`, `xor` |
| `--encode-integers` | Replace integers with arithmetic expressions |
| `--dead-code` | Inject unreachable code blocks |
| `--dead-density` | Dead code probability per statement (0.0–1.0) |
| `--opaque-predicates` | Use opaque predicates in dead code conditions |
| `--mba` | Mixed boolean-arithmetic encoding for `+`/`-` operations |
| `--string-array` | Extract strings to rotated array |
| `--flatten` | Control flow flattening (Python/JS) |
| `--anti-debug` | Inject debugger detection (Python/JS) |
| `--compress` | zlib+b64 compression wrapper |
| `--strip-comments` | Remove comments |
| `--strip-docstrings` | Remove docstrings (Python) |
| `--seed` | Random seed for reproducible output |
| `-w, --watch` | Watch mode — re-obfuscate on file changes |
| `-q, --quiet` | Suppress stats output |
| `--json-stats` | Output stats as JSON |

</details>

<br/>

---

<br/>

## Limitations

- **Transpiler is pattern-based**, not AST-based for JS/Go. Complex constructs (decorators, generators, goroutines) pass through.
- **Control flow flattening** skips functions with nested control flow to preserve semantics.
- **Go** doesn't support anti-debug or compression wrappers.
- **String array extraction** uses regex — edge cases with nested quotes exist.
- **Obfuscation is not encryption.** It raises the cost of reverse engineering. It doesn't prevent it.

<br/>

---

<br/>

## Project Structure

```
snailobfuscator/
├── snailobfuscator.py   # The whole engine. One file.
├── assets/
│   └── banner.svg
├── LICENSE
└── README.md
```

That's it. That's the project.

<br/>

---

<br/>

<p align="center">
  <b>Built by <a href="https://snailsploit.com">SnailSploit</a></b><br/>
  <sub>Creator of <a href="https://snailsploit.com/frameworks/aatmf">AATMF</a> · Author of <a href="https://snailsploit.com/adversarial-minds">Adversarial Minds</a> · NVD Contributor</sub><br/><br/>
  <a href="https://snailsploit.com"><img src="https://img.shields.io/badge/snailsploit.com-1A1A2E?style=for-the-badge&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PHRleHQgeT0iMTgiIGZvbnQtc2l6ZT0iMTYiPvCfkYw8L3RleHQ+PC9zdmc+" alt="Website"/></a>
  <a href="https://medium.com/the-jailbreak-chef"><img src="https://img.shields.io/badge/The_Jailbreak_Chef-1A1A2E?style=for-the-badge&logo=medium&logoColor=00F0FF" alt="Medium"/></a>
  <a href="https://github.com/snailsploit"><img src="https://img.shields.io/badge/GitHub-1A1A2E?style=for-the-badge&logo=github&logoColor=ffffff" alt="GitHub"/></a>
</p>
