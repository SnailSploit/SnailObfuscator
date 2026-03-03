#!/usr/bin/env python3
"""
SnailObfuscator v2.0 CLI — Multi-language Code Obfuscation & Transpilation Engine
by SnailSploit

9 techniques • 3 languages • cross-compile • batch/watch mode
"""

import ast
import os
import sys
import re
import json
import time
import base64
import zlib
import random
import hashlib
import argparse
import textwrap
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, field

# ═══════════════════════════════════════════
# ─── CONFIG ───
# ═══════════════════════════════════════════

PRESETS: dict[str, dict] = {
    "light": dict(
        mangle_names=True, name_style="hex", encode_strings=False, string_method="random",
        encode_integers=False, dead_code=False, dead_code_density=0.0,
        strip_comments=True, strip_docstrings=True, anti_debug=False, compress=False,
        opaque_predicates=False, string_array=False, control_flow_flatten=False, mba_encoding=False,
    ),
    "medium": dict(
        mangle_names=True, name_style="hex", encode_strings=True, string_method="random",
        encode_integers=False, dead_code=True, dead_code_density=0.2,
        strip_comments=True, strip_docstrings=True, anti_debug=False, compress=False,
        opaque_predicates=False, string_array=False, control_flow_flatten=False, mba_encoding=False,
    ),
    "heavy": dict(
        mangle_names=True, name_style="il", encode_strings=True, string_method="xor",
        encode_integers=True, dead_code=True, dead_code_density=0.5,
        strip_comments=True, strip_docstrings=True, anti_debug=True, compress=False,
        opaque_predicates=True, string_array=False, control_flow_flatten=False, mba_encoding=True,
    ),
    "paranoid": dict(
        mangle_names=True, name_style="homoglyph", encode_strings=True, string_method="xor",
        encode_integers=True, dead_code=True, dead_code_density=0.7,
        strip_comments=True, strip_docstrings=True, anti_debug=True, compress=False,
        opaque_predicates=True, string_array=True, control_flow_flatten=True, mba_encoding=True,
    ),
    "fortress": dict(
        mangle_names=True, name_style="homoglyph", encode_strings=True, string_method="xor",
        encode_integers=True, dead_code=True, dead_code_density=0.8,
        strip_comments=True, strip_docstrings=True, anti_debug=True, compress=True,
        opaque_predicates=True, string_array=True, control_flow_flatten=True, mba_encoding=True,
    ),
}

LANG_EXTENSIONS: dict[str, str] = {
    "python": ".py", "javascript": ".js", "go": ".go",
}
EXT_TO_LANG: dict[str, str] = {v: k for k, v in LANG_EXTENSIONS.items()}

# ═══════════════════════════════════════════
# ─── LANGUAGE DEFINITIONS ───
# ═══════════════════════════════════════════

RESERVED: dict[str, set[str]] = {
    "python": {
        "self","cls","__init__","__name__","__main__","__doc__","__all__","__file__",
        "True","False","None","and","or","not","is","in","if","elif","else","for",
        "while","break","continue","return","yield","def","class","import","from","as",
        "try","except","finally","raise","with","pass","lambda","global","nonlocal",
        "assert","del","async","await",
        "print","range","len","int","str","float","list","dict","set","tuple","type",
        "bool","bytes","bytearray","complex","frozenset","object",
        "isinstance","hasattr","getattr","setattr","delattr","callable","super",
        "property","staticmethod","classmethod","open","input","map","filter","zip",
        "enumerate","sorted","reversed","min","max","sum","abs","round","pow",
        "hex","oct","bin","ord","chr","repr","hash","id","dir","vars",
        "compile","exec","eval","format","any","all","next","iter",
        "append","extend","insert","remove","pop","clear","index","count","sort",
        "reverse","copy","keys","values","items","get","update","add","discard",
        "read","write","close","encode","decode","strip","split","join","replace",
        "find","startswith","endswith","upper","lower","format",
        "Exception","ValueError","TypeError","KeyError","IndexError","RuntimeError",
        "StopIteration","GeneratorExit","SystemExit","OSError","IOError",
        "FileNotFoundError","ImportError","NameError","ZeroDivisionError",
        "__len__","__str__","__repr__","__eq__","__ne__","__lt__","__gt__",
        "__le__","__ge__","__add__","__sub__","__mul__","__truediv__",
        "__getitem__","__setitem__","__delitem__","__contains__","__iter__",
        "__next__","__enter__","__exit__","__call__","__hash__","__bool__",
    },
    "javascript": {
        "this","new","class","constructor","extends","super","static","get","set",
        "return","if","else","for","while","do","switch","case","default","break",
        "continue","throw","try","catch","finally","typeof","instanceof","in","of",
        "void","delete","yield","async","await","import","export","from","as",
        "const","let","var","function","true","false","null","undefined","NaN","Infinity",
        "console","log","warn","error","info","Math","Date","JSON","Object","Array",
        "String","Number","Boolean","Symbol","Map","Set","WeakMap","WeakSet","Promise",
        "RegExp","Error","TypeError","RangeError","ReferenceError","SyntaxError",
        "parseInt","parseFloat","isNaN","isFinite","setTimeout","setInterval",
        "fetch","document","window","globalThis","process","module","exports","require",
        "push","pop","shift","unshift","splice","slice","concat","join","reverse",
        "sort","filter","map","reduce","forEach","find","findIndex","every","some",
        "includes","indexOf","flat","assign","freeze","create","keys","values","entries",
        "from","isArray","then","catch","finally","resolve","reject","all",
        "charAt","charCodeAt","split","replace","match","search","trim",
        "startsWith","endsWith","repeat","substring","toLowerCase","toUpperCase",
        "length","prototype","__proto__","name","message","stack",
    },
    "go": {
        "break","default","func","interface","select","case","defer","go","map",
        "struct","chan","else","goto","package","switch","const","fallthrough","if",
        "range","type","continue","for","import","return","var",
        "bool","byte","complex64","complex128","error","float32","float64",
        "int","int8","int16","int32","int64","rune","string",
        "uint","uint8","uint16","uint32","uint64","uintptr",
        "true","false","iota","nil",
        "append","cap","close","complex","copy","delete","imag","len","make",
        "new","panic","print","println","real","recover",
        "fmt","os","io","log","strings","strconv","math","sort","sync","context",
        "Println","Printf","Sprintf","Fprintf","Errorf","Print",
        "main","init","Error","String","Len","Read","Write","Close","Open",
        "Marshal","Unmarshal","NewReader","NewWriter",
    },
}

ANTI_DEBUG: dict[str, Optional[str]] = {
    "python": (
        "import sys as _s\n"
        "if hasattr(_s,'gettrace') and _s.gettrace() is not None:\n"
        "    _s.exit(1)\n"
        "try:\n"
        "    import dis as _d;_d.dis=lambda *a,**k:None\n"
        "except Exception:\n"
        "    pass\n"
    ),
    "javascript": (
        "(function(){try{const _=Function.prototype.constructor;"
        "Function.prototype.constructor=function(){if(arguments[0]&&"
        "arguments[0].includes('debugger'))return function(){};"
        "return _.apply(this,arguments)};"
        "setInterval(function(){(function(){return false;})"
        "['constructor']('debugger')['call']()},50)}catch(e){}})();\n"
    ),
    "go": None,
}


# ═══════════════════════════════════════════
# ─── NAME MANGLER ───
# ═══════════════════════════════════════════

class NameMangler:
    _HOMOGLYPHS: list[list[str]] = [
        ["\u0430", "\u0251", "\u03b1"],   # a
        ["\u0435", "\u0451", "\u03b5"],   # e
        ["\u043e", "\u03bf", "\u03c3"],   # o
        ["\u0440", "\u03c1", "\u03f1"],   # p/r
        ["\u0441", "\u03f2", "\u0188"],   # c
        ["\u03bd", "\u03c5", "\u028b"],   # v/u
        ["\u0456", "\u026a", "\u03b9"],   # i
        ["\u0261", "\u0262", "\u01e5"],   # g
    ]

    def __init__(self, style: str = "hex", seed: Optional[int] = None) -> None:
        self.style = style
        self.map: dict[str, str] = {}
        self.counter = 0
        self.rng = random.Random(seed)

    def mangle(self, name: str, reserved: set[str]) -> str:
        if name.startswith("__") or name in reserved:
            return name
        if name not in self.map:
            self.map[name] = self._gen()
        return self.map[name]

    def _gen(self) -> str:
        self.counter += 1
        if self.style == "hex":
            return f"_0x{self.counter:04x}"
        if self.style == "il":
            chars = "Il1"
            return "_" + "".join(self.rng.choice(chars) for _ in range(8))
        if self.style == "oo":
            chars = "O0o"
            return "_" + "".join(self.rng.choice(chars) for _ in range(8))
        if self.style == "homoglyph":
            return self._gen_homoglyph()
        return f"_{self.counter}"

    def _gen_homoglyph(self) -> str:
        length = self.rng.randint(6, 9)
        name = "_"
        for _ in range(length):
            gset = self.rng.choice(self._HOMOGLYPHS)
            name += self.rng.choice(gset)
        name += str(self.counter)
        return name


# ═══════════════════════════════════════════
# ─── STRING ENCODERS ───
# ═══════════════════════════════════════════

def _pick_method(method: str, choices: list[str], rng: random.Random) -> str:
    return rng.choice(choices) if method == "random" else method


def encode_string_python(s: str, method: str, rng: random.Random) -> str:
    if len(s) <= 2:
        return repr(s)
    m = _pick_method(method, ["b64", "hex", "chr", "xor"], rng)
    if m == "b64":
        enc = base64.b64encode(s.encode()).decode()
        return f'__import__("base64").b64decode("{enc}").decode()'
    if m == "hex":
        h = s.encode().hex()
        return f'bytes.fromhex("{h}").decode()'
    if m == "chr":
        ords = ",".join(str(ord(c)) for c in s)
        return f'"".join(chr(c) for c in [{ords}])'
    if m == "xor":
        key = rng.randint(1, 254)
        xored = ",".join(str(ord(c) ^ key) for c in s)
        return f'"".join(chr(c^{key}) for c in [{xored}])'
    return repr(s)


def encode_string_js(s: str, method: str, rng: random.Random) -> str:
    if len(s) <= 2:
        return json.dumps(s)
    m = _pick_method(method, ["b64", "hex", "chr", "xor"], rng)
    if m == "b64":
        enc = base64.b64encode(s.encode()).decode()
        return f'atob("{enc}")'
    if m == "hex":
        h = "".join(f"\\x{b:02x}" for b in s.encode())
        return f'"{h}"'
    if m == "chr":
        ords = ",".join(str(ord(c)) for c in s)
        return f"String.fromCharCode({ords})"
    if m == "xor":
        key = rng.randint(1, 254)
        xored = ",".join(str(ord(c) ^ key) for c in s)
        return f'[{xored}].map(c=>String.fromCharCode(c^{key})).join("")'
    return json.dumps(s)


def encode_string_go(s: str, method: str, rng: random.Random) -> str:
    if len(s) <= 2:
        return f'"{s}"'
    m = _pick_method(method, ["hex", "chr", "xor"], rng)
    if m in ("b64", "hex"):
        h = "".join(f"\\x{b:02x}" for b in s.encode())
        return f'"{h}"'
    if m == "chr":
        ords = ",".join(str(ord(c)) for c in s)
        return f"string([]byte{{{ords}}})"
    if m == "xor":
        key = rng.randint(1, 254)
        xored = ",".join(str(ord(c) ^ key) for c in s)
        return f"func()string{{b:=[]byte{{{xored}}};for i:=range b{{b[i]^={key}}};return string(b)}}()"
    return f'"{s}"'


STRING_ENCODERS = {
    "python": encode_string_python,
    "javascript": encode_string_js,
    "go": encode_string_go,
}


# ═══════════════════════════════════════════
# ─── INTEGER ENCODING ───
# ═══════════════════════════════════════════

def encode_int(n: int, rng: random.Random) -> str:
    if abs(n) < 2:
        return str(n)
    r = rng.randint(0, 2)
    if r == 0:
        a = rng.randint(1, 1000)
        return f"({n + a}-{a})"
    if r == 1:
        s = rng.randint(1, 4)
        b = n >> s
        rem = n - (b << s)
        return f"(({b}<<{s})+{rem})"
    a = rng.randint(2, 50)
    q = n // a
    rem = n - a * q
    return f"({a}*{q}+{rem})"


# ═══════════════════════════════════════════
# ─── MBA (Mixed Boolean-Arithmetic) ───
# ═══════════════════════════════════════════

def mba_encode(a: str, op: str, b: str, rng: random.Random) -> Optional[str]:
    if op == "+":
        templates = [
            f"(({a}&{b})*2+({a}^{b}))",
            f"(({a}|{b})+({a}&{b}))",
            f"(2*({a}&{b})+({a}^{b}))",
        ]
        return rng.choice(templates)
    if op == "-":
        return f"(({a}^{b})-2*(~{a}&{b}))"
    return None


# ═══════════════════════════════════════════
# ─── OPAQUE PREDICATES ───
# ═══════════════════════════════════════════

def opaque_predicate(want_true: bool, lang: str, rng: random.Random) -> str:
    x = rng.randint(2, 100)
    sq = f"{x}*{x}" if lang == "go" else f"{x}**2"
    eq = "===" if lang == "javascript" else "=="
    if want_true:
        preds = [
            f"({sq}+{x})%2{eq}0",
            f"{x}*{x}>=0",
            f"({x}|1)>0",
        ]
    else:
        preds = [
            f"{sq}+1{eq}0",
            f"({x}&1)+(({x}>>1)&1)>3",
        ]
    return rng.choice(preds)


# ═══════════════════════════════════════════
# ─── DEAD CODE GENERATORS ───
# ═══════════════════════════════════════════

def dead_code_python(mangler: NameMangler, reserved: set[str], cfg: dict, rng: random.Random) -> str:
    use_op = cfg.get("opaque_predicates", False)
    cond = lambda: opaque_predicate(False, "python", rng) if use_op else f"{rng.randint(100, 999)}=={rng.randint(1000, 9999)}"
    templates = [
        lambda: f"if {cond()}:\n    {mangler._gen()}={rng.randint(0,65535)}",
        lambda: f"try:\n    {mangler._gen()}={rng.randint(0,65535)}\nexcept {rng.choice(['Exception','ValueError','TypeError','RuntimeError'])}:\n    pass",
        lambda: f"for {mangler._gen()} in range({rng.randint(1,10)}):\n    if {cond()}:\n        break",
        lambda: f"{mangler._gen()}=lambda {mangler._gen()}:{mangler._gen()}^{rng.randint(0,65535)}",
    ]
    return rng.choice(templates)()


def dead_code_js(mangler: NameMangler, reserved: set[str], cfg: dict, rng: random.Random) -> str:
    use_op = cfg.get("opaque_predicates", False)
    cond = lambda: opaque_predicate(False, "javascript", rng) if use_op else f"{rng.randint(100,999)}==={rng.randint(1000,9999)}"
    templates = [
        lambda: f"if({cond()}){{let {mangler._gen()}={rng.randint(0,65535)};}}",
        lambda: f"try{{let {mangler._gen()}={rng.randint(0,65535)};}}catch(_e){{}}",
        lambda: f"const {mangler._gen()}=({mangler._gen()})=>{mangler._gen()}^{rng.randint(0,65535)};",
        lambda: f"void function {mangler._gen()}(){{return {rng.randint(0,65535)};}};",
    ]
    return rng.choice(templates)()


def dead_code_go(mangler: NameMangler, reserved: set[str], cfg: dict, rng: random.Random) -> str:
    use_op = cfg.get("opaque_predicates", False)
    cond = lambda: opaque_predicate(False, "go", rng) if use_op else f"{rng.randint(100,999)}=={rng.randint(1000,9999)}"
    templates = [
        lambda: f"if {cond()} {{\n\t{mangler._gen()}:={rng.randint(0,65535)}\n\t_={mangler._gen()}\n}}",
        lambda: f"{{\n\t{mangler._gen()}:={rng.randint(0,65535)}\n\t_={mangler._gen()}\n}}",
    ]
    return rng.choice(templates)()


DEAD_GENERATORS = {"python": dead_code_python, "javascript": dead_code_js, "go": dead_code_go}


# ═══════════════════════════════════════════
# ─── STRING ARRAY EXTRACTION ───
# ═══════════════════════════════════════════

def extract_strings_to_array(code: str, lang: str, rng: random.Random) -> str:
    if lang == "go":
        pattern = re.compile(r'"([^"\\\n]|\\.){3,}"')
    else:
        pattern = re.compile(r"""(?<!f)(?<![a-zA-Z])('[^'\\\n]{3,}(?:\\.[^'\\\n]*)*'|"[^"\\\n]{3,}(?:\\.[^"\\\n]*)*")""")

    strings: list[str] = []
    PH = "___STRARR___"

    def replacer(m: re.Match) -> str:
        s = m.group(0)
        strings.append(s[1:-1])
        return f"{PH}{len(strings)-1}{PH}"

    modified = pattern.sub(replacer, code)
    if not strings:
        return code

    rotation = rng.randint(1, len(strings))
    rotated = strings[rotation:] + strings[:rotation]
    n = len(strings)
    arr_name, rot_name = "_sArr", "_sRot"

    if lang == "python":
        encoded = ",".join(repr(s) for s in rotated)
        decl = f"{arr_name}=[{encoded}]\ndef {rot_name}(i):return {arr_name}[(i+{rotation})%{n}]\n"
        accessor = lambda i: f"{rot_name}({i})"
    elif lang == "javascript":
        encoded = ",".join(json.dumps(s) for s in rotated)
        decl = f"const {arr_name}=[{encoded}];const {rot_name}=i=>{arr_name}[(i+{rotation})%{n}];\n"
        accessor = lambda i: f"{rot_name}({i})"
    else:
        encoded = ",".join(f'"{s}"' for s in rotated)
        decl = f"var {arr_name}=[]string{{{encoded}}}\nfunc {rot_name}(i int)string{{return {arr_name}[(i+{rotation})%{n}]}}\n"
        accessor = lambda i: f"{rot_name}({i})"

    result = modified
    for i in range(n):
        result = result.replace(f"{PH}{i}{PH}", accessor(i))
    return decl + result


# ═══════════════════════════════════════════
# ─── CONTROL FLOW FLATTENING ───
# ═══════════════════════════════════════════

def flatten_control_flow(code: str, lang: str, rng: random.Random) -> str:
    lines = code.split("\n")
    result: list[str] = []
    i = 0

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if lang == "python" and re.match(r'^def\s+\w+\s*\([^)]*\)\s*:', stripped):
            result.append(line)
            i += 1
            body: list[str] = []
            if i < len(lines):
                base_indent = len(lines[i]) - len(lines[i].lstrip()) if lines[i].strip() else 4
            else:
                base_indent = 4
            while i < len(lines):
                cl = lines[i]
                ci = len(cl) - len(cl.lstrip()) if cl.strip() else base_indent
                if not cl.strip() or ci >= base_indent:
                    body.append(cl)
                    i += 1
                else:
                    break

            if 3 <= len(body) <= 20:
                # Skip if body contains control flow (can't safely flatten)
                has_control = any(
                    bl.strip().startswith(kw)
                    for bl in body
                    for kw in ("for ", "while ", "if ", "elif ", "else:", "try:", "except ", "with ")
                    if bl.strip()
                )
                if not has_control:
                    indent = " " * base_indent
                    states: list[list[str]] = []
                    cur: list[str] = []
                    for bl in body:
                        if not bl.strip():
                            cur.append(bl)
                            continue
                        cur.append(bl)
                        if bl.strip() and not bl.strip().endswith(":"):
                            states.append(cur[:])
                            cur = []
                    if cur:
                        states.append(cur)

                    if len(states) >= 2:
                        order = list(range(len(states)))
                        rng.shuffle(order)
                        sm2 = {}
                        for orig_idx in range(len(states)):
                            sm2[orig_idx] = order.index(orig_idx)

                        result.append(f"{indent}_state = {sm2[0]}")
                        result.append(f"{indent}while True:")
                        for si in range(len(states)):
                            kw = "if" if si == 0 else "elif"
                            result.append(f"{indent}    {kw} _state == {sm2[si]}:")
                            for sl in states[si]:
                                result.append(f"{indent}        {sl.strip()}")
                            if si < len(states) - 1:
                                result.append(f"{indent}        _state = {sm2[si + 1]}")
                            else:
                                result.append(f"{indent}        break")
                        continue

            result.extend(body)
            continue

        if lang == "javascript" and re.match(r'^(?:function|async\s+function)\s+\w+\s*\([^)]*\)\s*\{?', stripped):
            result.append(line)
            i += 1
            body_lines: list[str] = []
            brace_depth = 1
            while i < len(lines) and brace_depth > 0:
                cl = lines[i]
                brace_depth += cl.count("{") - cl.count("}")
                if brace_depth > 0:
                    body_lines.append(cl)
                else:
                    result.extend(_flatten_js_body(body_lines, rng))
                    result.append(cl)
                i += 1
            continue

        result.append(line)
        i += 1

    return "\n".join(result)


def _flatten_js_body(body_lines: list[str], rng: random.Random) -> list[str]:
    if len(body_lines) < 3 or len(body_lines) > 25:
        return body_lines
    stmts: list[str] = []
    cur: list[str] = []
    for bl in body_lines:
        if not bl.strip():
            continue
        cur.append(bl)
        if bl.strip().endswith(";") or bl.strip().endswith("}"):
            stmts.append("\n".join(cur))
            cur = []
    if cur:
        stmts.append("\n".join(cur))
    if len(stmts) < 2:
        return body_lines

    order = list(range(len(stmts)))
    rng.shuffle(order)
    sm = {orig: order.index(orig) for orig in range(len(stmts))}

    r: list[str] = []
    r.append(f"  let _state = {sm[0]};")
    r.append("  while (true) {")
    r.append("    switch (_state) {")
    for si in range(len(stmts)):
        r.append(f"      case {sm[si]}:")
        r.append(f"        {stmts[si].strip()}")
        next_state = sm[si + 1] if si < len(stmts) - 1 else -1
        r.append(f"        _state = {next_state}; break;")
    r.append("      default: break;")
    r.append("    }")
    r.append("    if (_state === -1) break;")
    r.append("  }")
    return r


# ═══════════════════════════════════════════
# ─── TRANSPILER ───
# ═══════════════════════════════════════════

def transpile(source: str, from_lang: str, to_lang: str) -> str:
    if from_lang == to_lang:
        return source

    if from_lang == "python" and to_lang == "javascript":
        return _py_to_js(source)
    if from_lang == "javascript" and to_lang == "python":
        return _js_to_py(source)
    if from_lang == "python" and to_lang == "go":
        return _py_to_go(source)
    # Unsupported combos: pass through
    return source


def _convert_py_line(line: str) -> str:
    """Apply common Python→JS token conversions to a line."""
    l = line.replace("self.", "this.")
    l = l.replace(".append(", ".push(")
    l = l.replace("print(", "console.log(")
    # f-strings → template literals
    l = re.sub(r'f"([^"]*)"', lambda m: "`" + re.sub(r'\{([^}]+)\}', r'${\1}', m.group(1)) + "`", l)
    l = re.sub(r"f'([^']*)'", lambda m: "`" + re.sub(r'\{([^}]+)\}', r'${\1}', m.group(1)) + "`", l)
    return l


def _py_to_js(source: str) -> str:
    lines = source.split("\n")
    result: list[str] = ["// Transpiled from Python\n"]
    indent_stack: list[int] = []  # stack of indentation levels that opened braces

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip()) if stripped else 0
        pad = " " * indent

        # Close braces for dedented lines
        if stripped:
            while indent_stack and indent <= indent_stack[-1]:
                close_indent = indent_stack.pop()
                result.append(" " * close_indent + "}")

        if not stripped:
            result.append("")
            i += 1
            continue

        # Skip __name__ guard, transpile body directly
        if stripped == 'if __name__ == "__main__":':
            i += 1
            while i < len(lines):
                ns = lines[i].strip()
                if ns:
                    result.append(_convert_py_line(ns) + ";")
                i += 1
            break

        # Comments
        if stripped.startswith("#"):
            result.append(pad + "//" + stripped[1:])
            i += 1
            continue

        # Class
        m = re.match(r'^class\s+(\w+)(?:\(([^)]*)\))?:', stripped)
        if m:
            ext = f" extends {m.group(2)}" if m.group(2) and m.group(2) != "object" else ""
            result.append(f"{pad}class {m.group(1)}{ext} {{")
            indent_stack.append(indent)
            i += 1
            continue

        # __init__
        if re.match(r'^def\s+__init__\s*\(self', stripped):
            args = re.search(r'\(self,?\s*(.*?)\)\s*:', stripped).group(1)
            result.append(f"{pad}constructor({args}) {{")
            indent_stack.append(indent)
            i += 1
            continue

        # Method (self param)
        m = re.match(r'^def\s+(\w+)\s*\(self,?\s*(.*?)\)\s*:', stripped)
        if m:
            result.append(f"{pad}{m.group(1)}({m.group(2)}) {{")
            indent_stack.append(indent)
            i += 1
            continue

        # Top-level function
        m = re.match(r'^def\s+(\w+)\s*\(([^)]*)\)\s*:', stripped)
        if m:
            result.append(f"{pad}function {m.group(1)}({m.group(2)}) {{")
            indent_stack.append(indent)
            i += 1
            continue

        # For loop
        m = re.match(r'^for\s+(\w+)\s+in\s+(.*?):', stripped)
        if m:
            iterable = _convert_py_line(m.group(2))
            result.append(f"{pad}for (const {m.group(1)} of {iterable}) {{")
            indent_stack.append(indent)
            i += 1
            continue

        # While
        m = re.match(r'^while\s+(.*?):', stripped)
        if m:
            cond = "true" if m.group(1) == "True" else _convert_py_line(m.group(1))
            result.append(f"{pad}while ({cond}) {{")
            indent_stack.append(indent)
            i += 1
            continue

        # If/elif/else
        if stripped.startswith("if ") and stripped.endswith(":"):
            result.append(f"{pad}if ({_convert_py_line(stripped[3:-1])}) {{")
            indent_stack.append(indent)
            i += 1
            continue
        if stripped.startswith("elif ") and stripped.endswith(":"):
            result.append(f"{pad}}} else if ({_convert_py_line(stripped[5:-1])}) {{")
            # Don't push — elif reuses the if's brace level
            i += 1
            continue
        if stripped == "else:":
            result.append(f"{pad}}} else {{")
            i += 1
            continue

        # Try/except
        if stripped == "try:":
            result.append(f"{pad}try {{")
            indent_stack.append(indent)
            i += 1
            continue
        m = re.match(r'^except\s*(.*?):', stripped)
        if m:
            result.append(f"{pad}}} catch (e) {{")
            i += 1
            continue

        # Return
        if stripped.startswith("return "):
            result.append(f"{pad}{_convert_py_line(stripped)};")
            i += 1
            continue

        # General statement
        l = _convert_py_line(line)
        ls = l.strip()
        if ls and not ls.endswith("{") and not ls.endswith("}") and not ls.startswith("//"):
            # Add const for bare assignments at function scope
            if re.match(r'^\s+\w+\s*=\s*', l) and "this." not in l and not re.match(r'^\s+\w+\.\w+', l):
                l = re.sub(r'^(\s+)(\w+)(\s*=)', r'\1const \2\3', l, count=1)
            elif re.match(r'^\w+\s*=\s*', l):
                l = re.sub(r'^(\w+)(\s*=)', r'const \1\2', l, count=1)
            result.append(l.rstrip() + ";")
        else:
            result.append(l)
        i += 1

    # Close remaining braces
    while indent_stack:
        close_indent = indent_stack.pop()
        result.append(" " * close_indent + "}")

    return "\n".join(result)


def _js_to_py(source: str) -> str:
    lines = source.split("\n")
    result: list[str] = ["# Transpiled from JavaScript\n"]

    for line in lines:
        stripped = line.strip()
        indent = len(line) - len(line.lstrip()) if stripped else 0
        pad = " " * indent

        if not stripped:
            result.append("")
            continue
        if stripped in ("}", "};", ");"):
            continue

        # Comments
        if stripped.startswith("//"):
            result.append(f"{pad}#{stripped[2:]}")
            continue

        # Class
        m = re.match(r'^class\s+(\w+)(?:\s+extends\s+(\w+))?\s*\{?', stripped)
        if m:
            ext = f"({m.group(2)})" if m.group(2) else ""
            result.append(f"{pad}class {m.group(1)}{ext}:")
            continue

        # Constructor
        if stripped.startswith("constructor("):
            args = re.search(r'constructor\((.*?)\)', stripped).group(1)
            result.append(f"{pad}def __init__(self{', ' + args if args else ''}):")
            continue

        # For..of — must check before method detection
        m = re.match(r'for\s*\(\s*(?:const|let|var)\s+(\w+)\s+of\s+(.*?)\)\s*\{?', stripped)
        if m:
            result.append(f"{pad}for {m.group(1)} in {m.group(2)}:")
            continue

        # Top-level function — check before method detection
        m = re.match(r'^(?:async\s+)?function\s+(\w+)\s*\(([^)]*)\)', stripped)
        if m:
            result.append(f"{pad}def {m.group(1)}({m.group(2)}):")
            continue

        # Method in class (identifier followed by parens at indent > 0)
        m = re.match(r'^(\w+)\s*\(([^)]*)\)\s*\{?\s*$', stripped)
        if m and indent > 0:
            result.append(f"{pad}def {m.group(1)}(self{', ' + m.group(2) if m.group(2) else ''}):")
            continue

        # If/else if/else
        m = re.match(r'if\s*\((.*)\)\s*\{?$', stripped)
        if m:
            result.append(f"{pad}if {m.group(1)}:")
            continue
        m = re.match(r'}\s*else\s+if\s*\((.*)\)\s*\{?', stripped)
        if m:
            result.append(f"{pad}elif {m.group(1)}:")
            continue
        if stripped in ("} else {", "else {"):
            result.append(f"{pad}else:")
            continue

        # General
        l = line.replace("this.", "self.").replace("console.log(", "print(").replace(".push(", ".append(")
        l = re.sub(r'\bnew\s+', '', l)
        l = re.sub(r'\b(?:const|let|var)\s+', '', l)
        l = re.sub(r';\s*$', '', l)
        l = l.rstrip().rstrip("{")
        # Template literals → f-strings
        l = re.sub(r'`([^`]*)`', lambda m: 'f"' + re.sub(r'\$\{([^}]+)\}', r'{\1}', m.group(1)) + '"', l)
        result.append(l)

    return "\n".join(result)


def _py_to_go(source: str) -> str:
    lines = source.split("\n")
    result: list[str] = ['package main\n\nimport "fmt"\n']
    indent_stack: list[int] = []

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip()) if stripped else 0
        pad = "\t" * max(indent // 4, 0)

        # Close braces for dedented lines
        if stripped:
            while indent_stack and indent <= indent_stack[-1]:
                close_indent = indent_stack.pop()
                result.append("\t" * max(close_indent // 4, 0) + "}")

        if not stripped:
            result.append("")
            i += 1
            continue

        if stripped.startswith("#"):
            result.append(f"{pad}//{stripped[1:]}")
            i += 1
            continue

        if stripped == 'if __name__ == "__main__":':
            result.append("func main() {")
            indent_stack.append(indent)
            i += 1
            continue

        m = re.match(r'^def\s+(\w+)\s*\(([^)]*)\)\s*:', stripped)
        if m:
            params = [a.strip() for a in m.group(2).split(",") if a.strip() and a.strip() != "self"]
            args = ", ".join(f"{a} interface{{}}" for a in params)
            result.append(f"{pad}func {m.group(1)}({args}) interface{{}} {{")
            indent_stack.append(indent)
            i += 1
            continue

        if stripped.startswith("print("):
            inner = re.search(r'print\((.*)\)', stripped).group(1)
            result.append(f"{pad}fmt.Println({inner})")
            i += 1
            continue

        m = re.match(r'^for\s+(\w+)\s+in\s+(.*?):', stripped)
        if m:
            result.append(f"{pad}for _, {m.group(1)} := range {m.group(2)} {{")
            indent_stack.append(indent)
            i += 1
            continue

        if stripped.startswith("if ") and stripped.endswith(":"):
            result.append(f"{pad}if {stripped[3:-1]} {{")
            indent_stack.append(indent)
            i += 1
            continue

        if stripped.startswith("return "):
            result.append(f"{pad}{stripped}")
            i += 1
            continue

        # Variable assignment
        l = re.sub(r'^(\s*)(\w+)\s*=\s*', r'\1\2 := ', line)
        l = l.replace("\t", pad)
        result.append(l)
        i += 1

    while indent_stack:
        close_indent = indent_stack.pop()
        result.append("\t" * max(close_indent // 4, 0) + "}")

    return "\n".join(result)


# ═══════════════════════════════════════════
# ─── LANGUAGE PATTERNS ───
# ═══════════════════════════════════════════

PATTERNS: dict[str, dict] = {
    "python": {
        "class": re.compile(r'^class\s+(\w+)'),
        "func_top": lambda line: re.match(r'^def\s+(\w+)', line),
        "var": re.compile(r'^(\w+)\s*=[^=]'),
        "var_exclude": lambda n, s: s.startswith("class ") or s.startswith("def ") or n.startswith("self") or n.startswith("__"),
        "comment_line": "#",
        "comment_block_start": None,
        "comment_block_end": None,
        "string_re": re.compile(r"""(?<!f)(?<![a-zA-Z=])('[^'\n]{3,}'|"[^"\n]{3,}")"""),
    },
    "javascript": {
        "class": re.compile(r'^class\s+(\w+)'),
        "func_top": lambda line: re.match(r'^(?:function|async\s+function)\s+(\w+)', line),
        "var": re.compile(r'^(?:const|let|var)\s+(\w+)\s*='),
        "var_exclude": lambda n, s: s.startswith("class ") or s.startswith("function ") or n.startswith("_"),
        "comment_line": "//",
        "comment_block_start": "/*",
        "comment_block_end": "*/",
        "string_re": re.compile(r"""(?<![a-zA-Z])('[^'\n]{3,}'|"[^"\n]{3,}")"""),
    },
    "go": {
        "class": re.compile(r'^type\s+(\w+)\s+struct'),
        "func_top": lambda line: (m := re.match(r'^func\s+(\w+)', line)) if m and m.group(1) not in ("main", "init") else None,
        "var": re.compile(r'^(?:var\s+)?(\w+)\s*:?='),
        "var_exclude": lambda n, s: s.startswith("type ") or s.startswith("func ") or s.startswith("package ") or s.startswith("import"),
        "comment_line": "//",
        "comment_block_start": "/*",
        "comment_block_end": "*/",
        "string_re": re.compile(r'"([^"\n]{3,})"'),
    },
}


# ═══════════════════════════════════════════
# ─── CORE OBFUSCATION PIPELINE ───
# ═══════════════════════════════════════════

def obfuscate(source: str, lang: str, cfg: dict, target_lang: Optional[str] = None) -> str:
    seed = cfg.get("seed")
    rng = random.Random(seed)

    # Step 0: Cross-compile
    if target_lang and target_lang != lang:
        source = transpile(source, lang, target_lang)
        lang = target_lang

    lines = source.split("\n")
    reserved = RESERVED.get(lang, set())
    pat = PATTERNS.get(lang, PATTERNS["python"])
    mangler = NameMangler(cfg.get("name_style", "hex"), seed)
    encode_str = STRING_ENCODERS.get(lang, encode_string_python)
    gen_dead = DEAD_GENERATORS.get(lang, dead_code_python)

    class_names: dict[str, str] = {}
    func_names: dict[str, str] = {}
    local_vars: dict[str, str] = {}

    # Pass 1: Identify names
    for line in lines:
        stripped = line.strip()
        m = pat["class"].match(stripped) if pat["class"] else None
        if m and m.group(1) not in reserved:
            class_names[m.group(1)] = mangler.mangle(m.group(1), reserved)

        func_m = pat["func_top"](line)
        if func_m and func_m.group(1) and func_m.group(1) not in reserved:
            func_names[func_m.group(1)] = mangler.mangle(func_m.group(1), reserved)

        var_m = pat["var"].match(stripped) if pat["var"] else None
        if var_m and not pat["var_exclude"](var_m.group(1), stripped) and var_m.group(1) not in reserved and not var_m.group(1).startswith("__"):
            if var_m.group(1) not in local_vars:
                local_vars[var_m.group(1)] = mangler.mangle(var_m.group(1), reserved)

    # Pass 2: Transform
    result: list[str] = []
    dead_mangler = NameMangler("hex", seed)
    in_block_comment = False
    cmt_line = pat.get("comment_line", "#")
    cmt_start = pat.get("comment_block_start")
    cmt_end = pat.get("comment_block_end")
    docstring_delims = ['"""', "'''"] if lang == "python" else []

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Block comments
        if in_block_comment:
            if cfg["strip_comments"] and cmt_end and cmt_end in stripped:
                in_block_comment = False
                i += 1
                continue
            if not cfg["strip_comments"]:
                if cmt_end and cmt_end in stripped:
                    in_block_comment = False
                result.append(line)
            i += 1
            continue

        if cmt_start and stripped.startswith(cmt_start):
            if cfg["strip_comments"]:
                if cmt_end not in stripped or stripped.index(cmt_end) <= stripped.index(cmt_start) + 1:
                    in_block_comment = True
                i += 1
                continue

        # Line comments
        if cfg["strip_comments"] and cmt_line and stripped.startswith(cmt_line):
            if not (lang == "python" and stripped.startswith("#!")):
                i += 1
                continue

        # Docstrings
        if lang == "python" and cfg.get("strip_docstrings", True):
            if any(stripped.startswith(d) for d in docstring_delims):
                delim = next(d for d in docstring_delims if stripped.startswith(d))
                if len(stripped) > 3 and stripped.endswith(delim):
                    i += 1
                    continue
                while i < len(lines) - 1:
                    i += 1
                    if any(lines[i].strip().endswith(d) for d in docstring_delims):
                        break
                i += 1
                continue

        # Inline comment removal
        if cfg["strip_comments"] and cmt_line:
            in_str = False
            str_ch = None
            clean: list[str] = []
            for j, c in enumerate(line):
                if in_str:
                    clean.append(c)
                    if c == str_ch and (j == 0 or line[j - 1] != "\\"):
                        in_str = False
                elif c in ('"', "'"):
                    in_str = True
                    str_ch = c
                    clean.append(c)
                elif line[j:j + len(cmt_line)] == cmt_line:
                    break
                else:
                    clean.append(c)
            line = "".join(clean).rstrip()

        # Name mangling
        if cfg.get("mangle_names", True):
            for orig, mangled in class_names.items():
                line = re.sub(rf'\b{re.escape(orig)}\b', mangled, line)
            for orig, mangled in func_names.items():
                line = re.sub(rf'\b{re.escape(orig)}\b', mangled, line)
            for orig, mangled in local_vars.items():
                line = re.sub(rf'(?<!\.)\b{re.escape(orig)}\b', mangled, line)

        # String encoding
        if cfg.get("encode_strings") and not cfg.get("string_array"):
            str_re = pat.get("string_re")
            if str_re:
                def _enc_str(m: re.Match) -> str:
                    s = m.group(0)
                    if s.startswith("f'") or s.startswith('f"'):
                        return s
                    inner = s[1:-1]
                    return encode_str(inner, cfg.get("string_method", "random"), rng)
                line = str_re.sub(_enc_str, line)

        # MBA encoding
        if cfg.get("mba_encoding"):
            def _mba_replace(m: re.Match) -> str:
                a, op, b = m.group(1), m.group(2), m.group(3)
                if re.match(r'^\d+$', a) or re.match(r'^\d+$', b):
                    return m.group(0)
                result = mba_encode(a, op, b, rng)
                return f"= {result}" if result else m.group(0)
            line = re.sub(r'=\s*(\w+)\s*([+-])\s*(\w+)', _mba_replace, line)

        # Integer encoding
        if cfg.get("encode_integers"):
            line = re.sub(
                r'(?<![_a-zA-Z0-9])(\d{2,})(?![_a-zA-Z0-9x])',
                lambda m: encode_int(int(m.group(1)), rng),
                line,
            )

        result.append(line)

        i += 1

    output = "\n".join(result)

    # Control flow flattening
    if cfg.get("control_flow_flatten") and lang in ("python", "javascript"):
        output = flatten_control_flow(output, lang, rng)

    # Dead code injection (post-flattening to avoid breaking multi-line blocks)
    if cfg.get("dead_code"):
        out_lines = output.split("\n")
        injected: list[str] = []
        for ol in out_lines:
            injected.append(ol)
            ol_stripped = ol.strip()
            if ol_stripped:
                skip_prefixes = ("class ", "def ", "func ", "type ", "function ",
                                 "async function ", "if __name__", "package ", "import ",
                                 "while ", "if ", "elif ", "else:", "for ", "try:", "except ",
                                 "switch ", "case ", "default:", "break", "return ", "_state")
                if (not ol_stripped.endswith(":") and not ol_stripped.endswith("{")
                        and not any(ol_stripped.startswith(p) for p in skip_prefixes)
                        and rng.random() < cfg.get("dead_code_density", 0.3)):
                    indent_n = len(ol) - len(ol.lstrip())
                    indent_s = "\t" * max(1, indent_n // 4) if lang == "go" else " " * indent_n
                    dead = gen_dead(dead_mangler, reserved, cfg, rng)
                    for dl in dead.split("\n"):
                        injected.append(indent_s + dl)
        output = "\n".join(injected)

    # String array extraction
    if cfg.get("string_array"):
        output = extract_strings_to_array(output, lang, rng)

    # Anti-debug
    if cfg.get("anti_debug") and ANTI_DEBUG.get(lang):
        output = ANTI_DEBUG[lang] + "\n" + output

    # Compression
    if cfg.get("compress"):
        if lang == "python":
            compressed = zlib.compress(output.encode())
            b64 = base64.b64encode(compressed).decode()
            output = f'import zlib,base64;exec(zlib.decompress(base64.b64decode("{b64}")).decode())'
        elif lang == "javascript":
            b64 = base64.b64encode(output.encode()).decode()
            output = f'eval(atob("{b64}"))'

    return output


# ═══════════════════════════════════════════
# ─── CLI ───
# ═══════════════════════════════════════════

class Colors:
    ORANGE = "\033[38;5;208m"
    PINK = "\033[38;5;198m"
    CYAN = "\033[38;5;87m"
    GREEN = "\033[38;5;82m"
    DIM = "\033[38;5;242m"
    BOLD = "\033[1m"
    RESET = "\033[0m"
    RED = "\033[38;5;196m"
    YELLOW = "\033[38;5;226m"

C = Colors


def banner() -> None:
    print(f"""{C.ORANGE}{C.BOLD}
  ┌─────────────────────────────────────┐
  │  🐌 SnailObfuscator v2.0 CLI       │
  │  Multi-language Obfuscation Engine  │
  │  9 techniques • 3 langs • xcompile │
  └─────────────────────────────────────┘{C.RESET}
""")


def detect_lang(path: Path) -> Optional[str]:
    ext = path.suffix.lower()
    return EXT_TO_LANG.get(ext)


def print_stats(original: str, obfuscated: str, elapsed: float, path: str,
                transpiled: bool = False, target_lang: str = "") -> None:
    orig_lines = original.count("\n") + 1
    obf_lines = obfuscated.count("\n") + 1
    orig_size = len(original.encode())
    obf_size = len(obfuscated.encode())
    ratio = ((obf_size / orig_size) - 1) * 100 if orig_size > 0 else 0
    ratio_color = C.ORANGE if ratio > 0 else C.CYAN

    print(f"  {C.DIM}├─{C.RESET} {C.BOLD}{path}{C.RESET}")
    print(f"  {C.DIM}│  {C.RESET}📏 {orig_lines} → {obf_lines} lines  "
          f"📦 {orig_size/1024:.1f}K → {obf_size/1024:.1f}K  "
          f"⏱ {elapsed:.1f}ms  "
          f"{ratio_color}{ratio:+.0f}%{C.RESET}")
    if transpiled:
        print(f"  {C.DIM}│  {C.PINK}↗ Cross-compiled → {target_lang}{C.RESET}")


def process_file(input_path: Path, output_path: Path, lang: str, cfg: dict,
                 target_lang: Optional[str] = None, quiet: bool = False) -> bool:
    try:
        source = input_path.read_text(encoding="utf-8")
    except Exception as e:
        print(f"  {C.RED}✗ Read error: {e}{C.RESET}")
        return False

    start = time.perf_counter()
    try:
        result = obfuscate(source, lang, cfg, target_lang)
    except Exception as e:
        print(f"  {C.RED}✗ Obfuscation error: {e}{C.RESET}")
        return False
    elapsed = (time.perf_counter() - start) * 1000

    # Determine output extension
    out_ext = LANG_EXTENSIONS.get(target_lang or lang, input_path.suffix)
    if output_path.is_dir():
        out_file = output_path / (input_path.stem + ".obf" + out_ext)
    else:
        out_file = output_path

    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(result, encoding="utf-8")

    if not quiet:
        is_transpiled = bool(target_lang and target_lang != lang)
        print_stats(source, result, elapsed, str(out_file), is_transpiled, target_lang or "")

    return True


def watch_mode(input_dir: Path, output_dir: Path, lang: Optional[str], cfg: dict,
               target_lang: Optional[str], extensions: list[str], quiet: bool) -> None:
    print(f"\n  {C.CYAN}👁 Watching {input_dir} for changes...{C.RESET}")
    print(f"  {C.DIM}   Extensions: {', '.join(extensions)}{C.RESET}")
    print(f"  {C.DIM}   Press Ctrl+C to stop{C.RESET}\n")

    mtimes: dict[str, float] = {}

    # Initial scan
    for ext in extensions:
        for f in input_dir.rglob(f"*{ext}"):
            mtimes[str(f)] = f.stat().st_mtime

    try:
        while True:
            changed: list[Path] = []
            for ext in extensions:
                for f in input_dir.rglob(f"*{ext}"):
                    fp = str(f)
                    mt = f.stat().st_mtime
                    if fp not in mtimes or mtimes[fp] < mt:
                        mtimes[fp] = mt
                        changed.append(f)

            for f in changed:
                file_lang = lang or detect_lang(f)
                if not file_lang:
                    continue
                rel = f.relative_to(input_dir)
                out = output_dir / rel.parent
                ts = time.strftime("%H:%M:%S")
                print(f"  {C.DIM}[{ts}]{C.RESET} {C.GREEN}⚡{C.RESET} {f.name}")
                process_file(f, out, file_lang, cfg, target_lang, quiet)

            time.sleep(1)
    except KeyboardInterrupt:
        print(f"\n  {C.DIM}Stopped watching.{C.RESET}")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="snailobfuscator",
        description="🐌 SnailObfuscator v2.0 — Multi-language Code Obfuscation & Transpilation Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
        presets:
          light     Name mangling + comment stripping
          medium    + string encoding + dead code (20%%)
          heavy     + integer encoding + anti-debug + MBA + opaque predicates
          paranoid  + string array + control flow flatten + homoglyphs
          fortress  Everything maxed + compression

        examples:
          %(prog)s -i script.py -o out.py --preset medium
          %(prog)s -i app.js --preset heavy --target python
          %(prog)s -d ./src -o ./dist --preset paranoid --watch
          %(prog)s -i main.go --mangle --encode-strings --method xor
        """),
    )

    # Input/output
    io = parser.add_argument_group("input/output")
    io.add_argument("-i", "--input", type=Path, help="Input file")
    io.add_argument("-d", "--dir", type=Path, help="Input directory (batch mode)")
    io.add_argument("-o", "--output", type=Path, help="Output file or directory (default: <input>.obf.<ext>)")
    io.add_argument("-r", "--recursive", action="store_true", help="Recurse into subdirectories")

    # Language
    lg = parser.add_argument_group("language")
    lg.add_argument("-l", "--lang", choices=["python", "javascript", "go"], help="Source language (auto-detect from extension)")
    lg.add_argument("--target", choices=["python", "javascript", "go"], help="Cross-compile to target language")

    # Preset
    parser.add_argument("-p", "--preset", choices=list(PRESETS.keys()), help="Obfuscation preset")

    # Individual techniques
    tech = parser.add_argument_group("techniques (override preset)")
    tech.add_argument("--mangle", action="store_true", default=None, help="Enable name mangling")
    tech.add_argument("--no-mangle", action="store_true", help="Disable name mangling")
    tech.add_argument("--name-style", choices=["hex", "il", "oo", "homoglyph"], help="Name mangling style")
    tech.add_argument("--encode-strings", action="store_true", default=None, help="Enable string encoding")
    tech.add_argument("--no-encode-strings", action="store_true", help="Disable string encoding")
    tech.add_argument("--string-method", choices=["random", "b64", "hex", "chr", "xor"], help="String encoding method")
    tech.add_argument("--encode-integers", action="store_true", default=None, help="Enable integer encoding")
    tech.add_argument("--dead-code", action="store_true", default=None, help="Enable dead code injection")
    tech.add_argument("--dead-density", type=float, help="Dead code density 0.0-1.0")
    tech.add_argument("--opaque-predicates", action="store_true", default=None, help="Use opaque predicates in dead code")
    tech.add_argument("--mba", action="store_true", default=None, help="Enable MBA encoding")
    tech.add_argument("--string-array", action="store_true", default=None, help="Enable string array extraction")
    tech.add_argument("--flatten", action="store_true", default=None, help="Enable control flow flattening")
    tech.add_argument("--anti-debug", action="store_true", default=None, help="Inject anti-debug code")
    tech.add_argument("--compress", action="store_true", default=None, help="Compress output (zlib+b64)")
    tech.add_argument("--strip-comments", action="store_true", default=None, help="Strip comments")
    tech.add_argument("--strip-docstrings", action="store_true", default=None, help="Strip docstrings (Python)")
    tech.add_argument("--seed", type=int, help="Random seed for reproducibility")

    # Modes
    modes = parser.add_argument_group("modes")
    modes.add_argument("-w", "--watch", action="store_true", help="Watch mode: auto-obfuscate on file changes")
    modes.add_argument("-q", "--quiet", action="store_true", help="Suppress stats output")
    modes.add_argument("--json-stats", action="store_true", help="Output stats as JSON")

    args = parser.parse_args()

    if not args.quiet:
        banner()

    # Build config
    if args.preset:
        cfg = dict(PRESETS[args.preset])
    else:
        cfg = dict(PRESETS["medium"])

    # Override with individual flags
    overrides = {
        "mangle_names": args.mangle if not args.no_mangle else False,
        "name_style": args.name_style,
        "encode_strings": args.encode_strings if not args.no_encode_strings else False,
        "string_method": args.string_method,
        "encode_integers": args.encode_integers,
        "dead_code": args.dead_code,
        "dead_code_density": args.dead_density,
        "opaque_predicates": args.opaque_predicates,
        "mba_encoding": args.mba,
        "string_array": args.string_array,
        "control_flow_flatten": args.flatten,
        "anti_debug": args.anti_debug,
        "compress": args.compress,
        "strip_comments": args.strip_comments,
        "strip_docstrings": args.strip_docstrings,
        "seed": args.seed,
    }
    for k, v in overrides.items():
        if v is not None:
            cfg[k] = v

    # Print active config
    if not args.quiet:
        preset_name = args.preset or "medium"
        active = [k for k, v in cfg.items() if v is True]
        print(f"  {C.DIM}Preset:{C.RESET} {C.BOLD}{preset_name}{C.RESET}  "
              f"{C.DIM}Techniques:{C.RESET} {', '.join(active)}")
        if args.target:
            print(f"  {C.PINK}Cross-compile → {args.target}{C.RESET}")
        print()

    # ── Watch Mode ──
    if args.watch:
        watch_dir = args.dir or (args.input.parent if args.input else Path("."))
        out_dir = args.output or watch_dir / "obfuscated"
        exts = [LANG_EXTENSIONS.get(args.lang, ".py")] if args.lang else [".py", ".js", ".go"]
        watch_mode(watch_dir, out_dir, args.lang, cfg, args.target, exts, args.quiet)
        return

    # ── Batch Mode ──
    if args.dir:
        input_dir = args.dir
        output_dir = args.output or input_dir / "obfuscated"
        output_dir.mkdir(parents=True, exist_ok=True)

        exts = [LANG_EXTENSIONS.get(args.lang)] if args.lang else [".py", ".js", ".go"]
        glob_fn = input_dir.rglob if args.recursive else input_dir.glob
        files = []
        for ext in exts:
            files.extend(glob_fn(f"*{ext}"))

        if not files:
            print(f"  {C.RED}No matching files found in {input_dir}{C.RESET}")
            sys.exit(1)

        print(f"  {C.BOLD}Processing {len(files)} files...{C.RESET}\n")
        success = 0
        total_start = time.perf_counter()
        for f in sorted(files):
            file_lang = args.lang or detect_lang(f)
            if not file_lang:
                continue
            rel = f.relative_to(input_dir)
            out = output_dir / rel.parent
            if process_file(f, out, file_lang, cfg, args.target, args.quiet):
                success += 1

        total_elapsed = (time.perf_counter() - total_start) * 1000
        print(f"\n  {C.GREEN}✓ {success}/{len(files)} files obfuscated{C.RESET} "
              f"{C.DIM}({total_elapsed:.0f}ms total){C.RESET}")
        if args.target:
            print(f"  {C.PINK}↗ Cross-compiled to {args.target}{C.RESET}")
        print(f"  {C.DIM}Output: {output_dir}{C.RESET}\n")
        return

    # ── Single File Mode ──
    if not args.input:
        # Stdin mode
        if not sys.stdin.isatty():
            source = sys.stdin.read()
            lang = args.lang or "python"
            result = obfuscate(source, lang, cfg, args.target)
            print(result)
            return
        parser.print_help()
        sys.exit(1)

    if not args.input.exists():
        print(f"  {C.RED}✗ File not found: {args.input}{C.RESET}")
        sys.exit(1)

    lang = args.lang or detect_lang(args.input)
    if not lang:
        print(f"  {C.RED}✗ Cannot detect language for {args.input.suffix}. Use --lang{C.RESET}")
        sys.exit(1)

    if args.output:
        out_path = args.output
    else:
        target_ext = LANG_EXTENSIONS.get(args.target or lang, args.input.suffix)
        out_path = args.input.with_suffix(f".obf{target_ext}")

    process_file(args.input, out_path, lang, cfg, args.target, args.quiet)

    if not args.quiet:
        print(f"\n  {C.GREEN}✓ Done{C.RESET}\n")


if __name__ == "__main__":
    main()
