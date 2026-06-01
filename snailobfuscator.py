#!/usr/bin/env python3
"""
SnailObfuscator v3.1 CLI — Multi-language Code Obfuscation Engine
by SnailSploit

  Python     AST transformer + polymorphic bytecode VM
  JS/Go      Token-based lexer
  C/C++/C#/Java   Token-based lexer with declaration heuristic
  Assembly   Token-based lexer (local labels only)

Techniques: name mangling, string encoding (b64/hex/chr/xor), integer encoding,
dead code, opaque predicates, MBA, string array, control-flow flattening,
bytecode virtualization, anti-debug, compression — plus metrics + verify modes.
"""
from __future__ import annotations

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
from abc import ABC, abstractmethod
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional, Dict, List, Set, Tuple, Any


# ═══════════════════════════════════════════
# ─── CONFIG ───
# ═══════════════════════════════════════════

@dataclass
class ObfConfig:
    mangle_names: bool = True
    name_style: str = "hex"
    encode_strings: bool = False
    string_method: str = "random"
    encode_integers: bool = False
    dead_code: bool = False
    dead_code_density: float = 0.0
    strip_comments: bool = True
    strip_docstrings: bool = True
    anti_debug: bool = False
    compress: bool = False
    opaque_predicates: bool = False
    string_array: bool = False
    control_flow_flatten: bool = False
    mba_encoding: bool = False
    virtualize: bool = False
    seed: Optional[int] = None

    @staticmethod
    def from_preset(name: str) -> "ObfConfig":
        presets: Dict[str, Dict[str, Any]] = {
            "light": dict(
                mangle_names=True, name_style="hex", strip_comments=True, strip_docstrings=True,
            ),
            "medium": dict(
                mangle_names=True, name_style="hex", encode_strings=True, string_method="random",
                dead_code=True, dead_code_density=0.2, strip_comments=True, strip_docstrings=True,
            ),
            "heavy": dict(
                mangle_names=True, name_style="il", encode_strings=True, string_method="xor",
                encode_integers=True, dead_code=True, dead_code_density=0.5,
                strip_comments=True, strip_docstrings=True, anti_debug=True,
                opaque_predicates=True, mba_encoding=True,
            ),
            "paranoid": dict(
                mangle_names=True, name_style="homoglyph", encode_strings=True, string_method="xor",
                encode_integers=True, dead_code=True, dead_code_density=0.7,
                strip_comments=True, strip_docstrings=True, anti_debug=True,
                opaque_predicates=True, string_array=True, control_flow_flatten=True, mba_encoding=True,
                virtualize=True,
            ),
            "fortress": dict(
                mangle_names=True, name_style="homoglyph", encode_strings=True, string_method="xor",
                encode_integers=True, dead_code=True, dead_code_density=0.8,
                strip_comments=True, strip_docstrings=True, anti_debug=True, compress=True,
                opaque_predicates=True, string_array=True, control_flow_flatten=True, mba_encoding=True,
                virtualize=True,
            ),
        }
        cfg = ObfConfig()
        for k, v in presets.get(name, presets["medium"]).items():
            setattr(cfg, k, v)
        return cfg


LANG_EXTENSIONS: Dict[str, str] = {"python": ".py", "javascript": ".js", "go": ".go", "c": ".c", "cpp": ".cpp", "csharp": ".cs", "java": ".java", "assembly": ".asm"}
EXT_TO_LANG: Dict[str, str] = {v: k for k, v in LANG_EXTENSIONS.items()}

RESERVED: Dict[str, Set[str]] = {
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
        "find","startswith","endswith","upper","lower",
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
    "c": {
        "auto","break","case","char","const","continue","default","do","double",
        "else","enum","extern","float","for","goto","if","inline","int","long",
        "register","restrict","return","short","signed","sizeof","static","struct",
        "switch","typedef","union","unsigned","void","volatile","while",
        "_Bool","_Complex","_Imaginary","bool","true","false","NULL","size_t",
        "ssize_t","int8_t","int16_t","int32_t","int64_t","uint8_t","uint16_t",
        "uint32_t","uint64_t","intptr_t","uintptr_t","ptrdiff_t","FILE",
        "printf","scanf","fprintf","sprintf","snprintf","fopen","fclose","fread",
        "fwrite","fgets","fputs","fgetc","fputc","perror","feof","ferror","fflush",
        "malloc","calloc","realloc","free","strcpy","strncpy","strcat","strncat",
        "strcmp","strncmp","strlen","strstr","strchr","strrchr","strdup","strtok",
        "memcpy","memset","memcmp","memmove","memchr",
        "abs","labs","exit","atexit","atoi","atof","atol","strtol","strtod",
        "getchar","putchar","puts","gets","getenv","setenv",
        "main","stdin","stdout","stderr","EOF","NULL","argc","argv","envp",
        "include","define","ifdef","ifndef","endif","pragma","error","undef","elif",
    },
    "cpp": {
        "alignas","alignof","and","and_eq","asm","auto","bitand","bitor","bool",
        "break","case","catch","char","char16_t","char32_t","class","compl","const",
        "constexpr","const_cast","continue","decltype","default","delete","do",
        "double","dynamic_cast","else","enum","explicit","export","extern","false",
        "float","for","friend","goto","if","inline","int","long","mutable",
        "namespace","new","noexcept","not","not_eq","nullptr","operator","or",
        "or_eq","private","protected","public","register","reinterpret_cast",
        "return","short","signed","sizeof","static","static_assert","static_cast",
        "struct","switch","template","this","thread_local","throw","true","try",
        "typedef","typeid","typename","union","unsigned","using","virtual","void",
        "volatile","wchar_t","while","xor","xor_eq","override","final","concept",
        "requires","co_await","co_yield","co_return",
        "std","cout","cin","cerr","clog","endl","string","wstring","vector","array",
        "list","deque","queue","stack","priority_queue","map","set","unordered_map",
        "unordered_set","multimap","multiset","pair","tuple","make_pair","make_tuple",
        "shared_ptr","unique_ptr","weak_ptr","make_shared","make_unique",
        "push_back","pop_back","push_front","pop_front","begin","end","cbegin",
        "cend","rbegin","rend","size","empty","front","back","clear","insert",
        "erase","find","count","contains","at","data","reserve","capacity","resize",
        "iostream","iomanip","fstream","sstream","ostream","istream","algorithm",
        "memory","functional","numeric","utility","type_traits","cstdlib","cstdio",
        "cstring","cmath","ctime","cstdint","exception","stdexcept","mutex","thread",
        "atomic","chrono","future","initializer_list",
        "size_t","ptrdiff_t","nullptr_t","ostream","istream",
        "main","argc","argv","NULL",
    },
    "csharp": {
        "abstract","as","base","bool","break","byte","case","catch","char","checked",
        "class","const","continue","decimal","default","delegate","do","double",
        "else","enum","event","explicit","extern","false","finally","fixed","float",
        "for","foreach","goto","if","implicit","in","int","interface","internal","is",
        "lock","long","namespace","new","null","object","operator","out","override",
        "params","private","protected","public","readonly","ref","return","sbyte",
        "sealed","short","sizeof","stackalloc","static","string","struct","switch",
        "this","throw","true","try","typeof","uint","ulong","unchecked","unsafe",
        "ushort","using","virtual","void","volatile","while",
        "async","await","var","dynamic","yield","global","partial","where","when",
        "add","remove","value","record","init","with","nameof","unmanaged","notnull",
        "System","Console","WriteLine","Write","ReadLine","ReadKey","Read","Clear",
        "Math","String","Int32","Int64","Boolean","Double","Single","Object",
        "List","Dictionary","HashSet","Queue","Stack","Array","Enumerable","Linq",
        "IEnumerable","ICollection","IList","IDictionary","IComparable","IComparer",
        "Length","Count","Capacity","Add","Remove","Contains","ContainsKey","Clear",
        "ToString","GetHashCode","Equals","Format","Parse","TryParse","Substring",
        "Split","Join","Replace","IndexOf","StartsWith","EndsWith","ToUpper","ToLower",
        "Trim","IsNullOrEmpty","IsNullOrWhiteSpace","Main","args","Length","Task",
        "Action","Func","Predicate","EventHandler","Exception","ArgumentException",
        "NullReferenceException","InvalidOperationException","IndexOutOfRangeException",
    },
    "java": {
        "abstract","assert","boolean","break","byte","case","catch","char","class",
        "const","continue","default","do","double","else","enum","extends","final",
        "finally","float","for","goto","if","implements","import","instanceof","int",
        "interface","long","native","new","null","package","private","protected",
        "public","return","short","static","strictfp","super","switch","synchronized",
        "this","throw","throws","transient","try","void","volatile","while","true",
        "false","var","yield","record","sealed","non-sealed","permits",
        "System","String","Object","Integer","Boolean","Double","Float","Long",
        "Short","Byte","Character","Number","Math","Thread","Runnable","Exception",
        "RuntimeException","IllegalArgumentException","IllegalStateException",
        "NullPointerException","IndexOutOfBoundsException","ClassCastException",
        "ArrayList","LinkedList","HashMap","LinkedHashMap","TreeMap","HashSet",
        "LinkedHashSet","TreeSet","Arrays","Collections","Stream","Optional",
        "List","Map","Set","Collection","Iterable","Iterator","Comparable","Comparator",
        "out","err","in","println","print","printf","format","main","args","length",
        "size","get","set","add","remove","contains","containsKey","put","getKey",
        "getValue","equals","hashCode","toString","compareTo","valueOf","parseInt",
        "parseDouble","parseLong","parseFloat","intValue","doubleValue","longValue",
        "isEmpty","clear","keySet","values","entrySet","stream","forEach","map",
        "filter","reduce","collect","of","empty","ofNullable","orElse","orElseGet",
        "isPresent","ifPresent","substring","charAt","indexOf","startsWith","endsWith",
        "toLowerCase","toUpperCase","trim","split","replace","concat","format",
        "java","lang","util","io","math","time","stream","function","nio","net",
        "BufferedReader","BufferedWriter","FileReader","FileWriter","Scanner","File",
        "InputStream","OutputStream","PrintStream","PrintWriter","IOException",
    },
    "assembly": {
        "section","global","extern","db","dw","dd","dq","resb","resw","resd","resq",
        "equ","times","mov","add","sub","mul","div","imul","idiv","inc","dec","neg",
        "and","or","xor","not","shl","shr","sal","sar","rol","ror","cmp","test",
        "jmp","je","jne","jg","jl","jge","jle","jz","jnz","jc","jnc","jo","jno",
        "push","pop","call","ret","leave","enter","int","syscall","sysret","hlt",
        "nop","lea","movzx","movsx","cmovz","cmovnz","setz","setnz",
        "eax","ebx","ecx","edx","esi","edi","esp","ebp",
        "rax","rbx","rcx","rdx","rsi","rdi","rsp","rbp","r8","r9","r10","r11",
        "r12","r13","r14","r15","ax","bx","cx","dx","al","ah","bl","bh","cl","ch",
        "dl","dh","byte","word","dword","qword","ptr","offset","near","far",
        "_start","main","exit",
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


# ═══════════════════════════════════════════
# ─── NAME MANGLER ───
# ═══════════════════════════════════════════

class NameMangler:
    # All entries verified stable under Python's NFKC identifier normalisation,
    # so an emitted identifier compares equal to its string-literal form.
    _HOMOGLYPHS: List[List[str]] = [
        ["\u0430", "\u0251", "\u03b1"],
        ["\u0435", "\u0451", "\u03b5"],
        ["\u043e", "\u03bf", "\u03c3"],
        ["\u0440", "\u03c1"],
        ["\u0441", "\u0188"],
        ["\u03bd", "\u03c5", "\u028b"],
        ["\u0456", "\u03b9"],
        ["\u0261", "\u01e5"],
    ]

    def __init__(self, style: str = "hex", seed: Optional[int] = None) -> None:
        self.style = style
        self.map: Dict[str, str] = {}
        self.counter = 0
        self.rng = random.Random(seed)

    def mangle(self, name: str, reserved: Set[str]) -> str:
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
            return "_" + "".join(self.rng.choice("Il1") for _ in range(8))
        if self.style == "oo":
            return "_" + "".join(self.rng.choice("O0o") for _ in range(8))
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
# ─── ENCODING HELPERS ───
# ═══════════════════════════════════════════

def _pick_method(method: str, choices: List[str], rng: random.Random) -> str:
    return rng.choice(choices) if method == "random" else method


def opaque_predicate(want_true: bool, lang: str, rng: random.Random) -> str:
    x = rng.randint(2, 100)
    sq = f"{x}*{x}" if lang == "go" else f"{x}**2"
    eq = "===" if lang == "javascript" else "=="
    if want_true:
        return rng.choice([f"({sq}+{x})%2{eq}0", f"{x}*{x}>=0", f"({x}|1)>0"])
    return rng.choice([f"{sq}+1{eq}0", f"({x}&1)+(({x}>>1)&1)>3"])


def mba_encode_add(a: ast.expr, b: ast.expr, rng: random.Random) -> ast.expr:
    """MBA: a+b -> (a&b)*2 + (a^b) at AST level."""
    if rng.randint(0, 1) == 0:
        return ast.BinOp(
            left=ast.BinOp(left=ast.BinOp(left=a, op=ast.BitAnd(), right=b),
                           op=ast.Mult(), right=ast.Constant(value=2)),
            op=ast.Add(),
            right=ast.BinOp(left=a, op=ast.BitXor(), right=b))
    return ast.BinOp(
        left=ast.BinOp(left=a, op=ast.BitOr(), right=b),
        op=ast.Add(),
        right=ast.BinOp(left=a, op=ast.BitAnd(), right=b))


def mba_encode_sub(a: ast.expr, b: ast.expr, rng: random.Random) -> ast.expr:
    """MBA: a-b -> (a^b) - 2*(~a & b)"""
    return ast.BinOp(
        left=ast.BinOp(left=a, op=ast.BitXor(), right=b),
        op=ast.Sub(),
        right=ast.BinOp(
            left=ast.Constant(value=2), op=ast.Mult(),
            right=ast.BinOp(left=ast.UnaryOp(op=ast.Invert(), operand=a),
                            op=ast.BitAnd(), right=b)))


# ═══════════════════════════════════════════
# ─── TOKENIZER (JS/Go) ───
# ═══════════════════════════════════════════

@dataclass
class Token:
    kind: str
    value: str
    pos: int = 0


class Tokenizer:
    """Context-aware tokenizer. Strings/comments are never confused with code."""

    _JS_PATTERNS: List[Tuple[str, str]] = [
        ("COMMENT_BLOCK", r"/\*[\s\S]*?\*/"),
        ("COMMENT_LINE",  r"//[^\n]*"),
        ("STRING",        r'`(?:[^`\\]|\\.)*`'),
        ("STRING",        r'"(?:[^"\\]|\\.)*"'),
        ("STRING",        r"'(?:[^'\\]|\\.)*'"),
        ("NUMBER",        r"0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?"),
        ("NAME",          r"[a-zA-Z_$][a-zA-Z0-9_$]*"),
        ("NEWLINE",       r"\n"),
        ("SPACE",         r"[ \t\r]+"),
        ("OTHER",         r"."),
    ]

    _GO_PATTERNS: List[Tuple[str, str]] = [
        ("COMMENT_BLOCK", r"/\*[\s\S]*?\*/"),
        ("COMMENT_LINE",  r"//[^\n]*"),
        ("STRING",        r'`[^`]*`'),
        ("STRING",        r'"(?:[^"\\]|\\.)*"'),
        ("NUMBER",        r"0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?"),
        ("NAME",          r"[a-zA-Z_][a-zA-Z0-9_]*"),
        ("NEWLINE",       r"\n"),
        ("SPACE",         r"[ \t\r]+"),
        ("OTHER",         r"."),
    ]


    _CLIKE_PATTERNS: List[Tuple[str, str]] = [
        ("COMMENT_BLOCK", r"/\*[\s\S]*?\*/"),
        ("COMMENT_LINE",  r"//[^\n]*"),
        ("STRING",        r'"(?:[^"\\]|\\.)*"'),
        ("CHAR",          r"'(?:[^'\\]|\\.)*'"),
        ("NUMBER",        r"0[xX][0-9a-fA-F]+|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?f?d?l?L?U?u?"),
        ("PREPROCESSOR",  r"^[ \t]*#[^\n]*"),
        ("NAME",          r"[a-zA-Z_][a-zA-Z0-9_]*"),
        ("NEWLINE",       r"\n"),
        ("SPACE",         r"[ \t\r]+"),
        ("OTHER",         r"."),
    ]

    _ASM_PATTERNS: List[Tuple[str, str]] = [
        ("COMMENT_LINE",  r";[^\n]*"),
        ("STRING",        r'"(?:[^"\\]|\\.)*"'),
        ("NUMBER",        r"0[xX][0-9a-fA-F]+|\d+"),
        ("NAME",          r"[a-zA-Z_\.][a-zA-Z0-9_\.]*"),
        ("NEWLINE",       r"\n"),
        ("SPACE",         r"[ \t\r]+"),
        ("OTHER",         r"."),
    ]

    def __init__(self, lang: str) -> None:
        if lang == "javascript": patterns = self._JS_PATTERNS
        elif lang == "go": patterns = self._GO_PATTERNS
        elif lang in ("c", "cpp", "csharp", "java"): patterns = self._CLIKE_PATTERNS
        elif lang == "assembly": patterns = self._ASM_PATTERNS
        else: patterns = self._JS_PATTERNS
        self._regex = re.compile(
            "|".join(f"(?P<{kind}_{i}>{pat})" for i, (kind, pat) in enumerate(patterns)),
            re.DOTALL)
        self._kind_map = {f"{kind}_{i}": kind for i, (kind, _) in enumerate(patterns)}

    def tokenize(self, source: str) -> List[Token]:
        tokens: List[Token] = []
        for m in self._regex.finditer(source):
            kind = self._kind_map.get(m.lastgroup, "OTHER")
            tokens.append(Token(kind=kind, value=m.group(), pos=m.start()))
        return tokens

    @staticmethod
    def join(tokens: List[Token]) -> str:
        return "".join(t.value for t in tokens)


# ═══════════════════════════════════════════
# ─── PYTHON VM (virtualization) ───
# ═══════════════════════════════════════════

class PythonVM:
    """Compiles eligible Python function bodies to a custom stack-based bytecode
    and emits a small interpreter that executes it.

    Each obfuscation run randomly permutes the opcode numbers so two runs over
    the same input produce genuinely different bytecode and interpreter (real
    polymorphism). Functions that use unsupported constructs (try/with/yield/
    classes/comprehensions/...) are left untouched.
    """

    OPS: List[str] = [
        "LOAD_CONST", "LOAD_LOCAL", "STORE_LOCAL", "LOAD_GLOBAL",
        "ADD", "SUB", "MUL", "DIV", "FLOORDIV", "MOD", "POW",
        "NEG", "NOT",
        "EQ", "NE", "LT", "GT", "LE", "GE",
        "JUMP", "JUMP_IF_FALSE", "JUMP_IF_TRUE",
        "CALL", "RETURN", "POP", "DUP",
    ]

    # AST nodes that compile_function() can handle. `For` is supported when
    # the iterable is a literal `range(...)` call — lowered to a while loop
    # at compile time so no extra opcodes are needed.
    _SUPPORTED = (
        ast.FunctionDef, ast.Return, ast.If, ast.While, ast.For, ast.Pass,
        ast.Assign, ast.AugAssign, ast.Expr,
        ast.BinOp, ast.UnaryOp, ast.Compare, ast.BoolOp,
        ast.Name, ast.Constant, ast.Call,
        ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow,
        ast.Eq, ast.NotEq, ast.Lt, ast.Gt, ast.LtE, ast.GtE,
        ast.Not, ast.USub, ast.UAdd, ast.And, ast.Or,
        ast.Load, ast.Store, ast.arguments, ast.arg,
    )

    @staticmethod
    def _is_range_for(node: ast.For) -> bool:
        """`for <var> in range(...)` with no `else` clause and a Name target."""
        return (
            isinstance(node.target, ast.Name)
            and not node.orelse
            and isinstance(node.iter, ast.Call)
            and isinstance(node.iter.func, ast.Name)
            and node.iter.func.id == "range"
            and not node.iter.keywords
            and 1 <= len(node.iter.args) <= 3
        )

    @staticmethod
    def _literal_int(node: ast.expr) -> Optional[int]:
        """Return the integer value if `node` is a literal int — handling the
        common UnaryOp(USub, Constant(n)) form Python parses negatives into."""
        if isinstance(node, ast.Constant) and isinstance(node.value, int) \
                and not isinstance(node.value, bool):
            return node.value
        if (isinstance(node, ast.UnaryOp)
                and isinstance(node.op, ast.USub)
                and isinstance(node.operand, ast.Constant)
                and isinstance(node.operand.value, int)
                and not isinstance(node.operand.value, bool)):
            return -node.operand.value
        return None

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        # Polymorphic opcode numbering: pick a fresh permutation per build
        codes = list(range(100, 100 + len(self.OPS)))
        rng.shuffle(codes)
        self.op: Dict[str, int] = {name: codes[i] for i, name in enumerate(self.OPS)}
        # Per-build runtime symbol names (also randomised so two builds don't
        # share a footprint when grep'd)
        self._vm_name = "_vm_" + "".join(rng.choice("abcdef0123456789") for _ in range(6))
        self._consts_name = "_K_" + "".join(rng.choice("abcdef0123456789") for _ in range(6))

    # ── eligibility ──

    def can_virtualize(self, fn: ast.FunctionDef) -> bool:
        if fn.decorator_list:
            return False
        if (fn.args.vararg or fn.args.kwarg or fn.args.kwonlyargs
                or fn.args.defaults or fn.args.posonlyargs):
            return False
        for child in fn.body:
            for node in ast.walk(child):
                if not isinstance(node, self._SUPPORTED):
                    return False
                if isinstance(node, ast.Assign):
                    if (len(node.targets) != 1
                            or not isinstance(node.targets[0], ast.Name)):
                        return False
                if isinstance(node, ast.AugAssign):
                    if not isinstance(node.target, ast.Name):
                        return False
                if isinstance(node, ast.Compare) and len(node.ops) != 1:
                    return False
                if isinstance(node, ast.For):
                    # Only `for var in range(...)` is virtualizable; anything
                    # else needs full iterator protocol support.
                    if not self._is_range_for(node):
                        return False
                if isinstance(node, ast.Call):
                    if node.keywords or not isinstance(node.func, ast.Name):
                        return False
        return True

    # ── compiler ──

    def compile_function(self, fn: ast.FunctionDef) -> Tuple[List[Tuple[int, int]], List[Any], List[str]]:
        consts: List[Any] = []
        locals_: List[str] = [a.arg for a in fn.args.args]
        instructions: List[List[int]] = []

        def add_const(v: Any) -> int:
            for i, c in enumerate(consts):
                if type(c) is type(v) and c == v:
                    return i
            consts.append(v)
            return len(consts) - 1

        def add_local(name: str) -> int:
            if name not in locals_:
                locals_.append(name)
            return locals_.index(name)

        def emit(op_name: str, arg: int = 0) -> int:
            instructions.append([self.op[op_name], arg])
            return len(instructions) - 1

        def patch_target(ip: int, target: int) -> None:
            instructions[ip][1] = target

        def expr(node: ast.AST) -> None:
            if isinstance(node, ast.Constant):
                emit("LOAD_CONST", add_const(node.value))
            elif isinstance(node, ast.Name):
                if node.id in locals_ or node.id in (a.arg for a in fn.args.args):
                    emit("LOAD_LOCAL", add_local(node.id))
                else:
                    emit("LOAD_GLOBAL", add_const(node.id))
            elif isinstance(node, ast.BinOp):
                expr(node.left); expr(node.right)
                emit({
                    ast.Add: "ADD", ast.Sub: "SUB", ast.Mult: "MUL",
                    ast.Div: "DIV", ast.FloorDiv: "FLOORDIV",
                    ast.Mod: "MOD", ast.Pow: "POW",
                }[type(node.op)])
            elif isinstance(node, ast.UnaryOp):
                expr(node.operand)
                if isinstance(node.op, ast.USub): emit("NEG")
                elif isinstance(node.op, ast.Not): emit("NOT")
                # UAdd: no-op
            elif isinstance(node, ast.Compare):
                expr(node.left); expr(node.comparators[0])
                emit({
                    ast.Eq: "EQ", ast.NotEq: "NE",
                    ast.Lt: "LT", ast.Gt: "GT",
                    ast.LtE: "LE", ast.GtE: "GE",
                }[type(node.ops[0])])
            elif isinstance(node, ast.BoolOp):
                # Short-circuit: AND folds with JUMP_IF_FALSE, OR with JUMP_IF_TRUE
                target_op = "JUMP_IF_FALSE" if isinstance(node.op, ast.And) else "JUMP_IF_TRUE"
                expr(node.values[0])
                jumps: List[int] = []
                for v in node.values[1:]:
                    emit("DUP")
                    jumps.append(emit(target_op, 0))
                    emit("POP")
                    expr(v)
                end = len(instructions)
                for j in jumps:
                    patch_target(j, end)
            elif isinstance(node, ast.Call):
                for a in node.args:
                    expr(a)
                if node.func.id in locals_:
                    emit("LOAD_LOCAL", add_local(node.func.id))
                else:
                    emit("LOAD_GLOBAL", add_const(node.func.id))
                emit("CALL", len(node.args))
            else:
                raise NotImplementedError(f"expr {type(node).__name__}")

        def stmt(node: ast.AST) -> None:
            if isinstance(node, ast.Return):
                if node.value is None:
                    emit("LOAD_CONST", add_const(None))
                else:
                    expr(node.value)
                emit("RETURN")
            elif isinstance(node, ast.Assign):
                expr(node.value)
                emit("STORE_LOCAL", add_local(node.targets[0].id))
            elif isinstance(node, ast.AugAssign):
                idx = add_local(node.target.id)
                emit("LOAD_LOCAL", idx)
                expr(node.value)
                emit({
                    ast.Add: "ADD", ast.Sub: "SUB", ast.Mult: "MUL",
                    ast.Div: "DIV", ast.FloorDiv: "FLOORDIV",
                    ast.Mod: "MOD", ast.Pow: "POW",
                }[type(node.op)])
                emit("STORE_LOCAL", idx)
            elif isinstance(node, ast.If):
                expr(node.test)
                jif = emit("JUMP_IF_FALSE", 0)
                for s in node.body:
                    stmt(s)
                if node.orelse:
                    jend = emit("JUMP", 0)
                    patch_target(jif, len(instructions))
                    for s in node.orelse:
                        stmt(s)
                    patch_target(jend, len(instructions))
                else:
                    patch_target(jif, len(instructions))
            elif isinstance(node, ast.While):
                start = len(instructions)
                expr(node.test)
                jif = emit("JUMP_IF_FALSE", 0)
                for s in node.body:
                    stmt(s)
                emit("JUMP", start)
                patch_target(jif, len(instructions))
                # while-else is not supported (would have failed eligibility)
            elif isinstance(node, ast.For):
                # Lowering: `for var in range(args)` becomes
                #   var = start; _limit = stop
                #   while var < _limit: <body>; var = var + step
                # Step sign matters: with negative step we flip the comparison.
                args = node.iter.args  # type: ignore[union-attr]
                if len(args) == 1:
                    start_expr = ast.Constant(value=0)
                    stop_expr = args[0]
                    step_value: Any = 1
                    step_expr: ast.expr = ast.Constant(value=1)
                elif len(args) == 2:
                    start_expr, stop_expr = args
                    step_value = 1
                    step_expr = ast.Constant(value=1)
                else:
                    start_expr, stop_expr, step_expr = args
                    step_value = self._literal_int(step_expr)
                var = node.target.id  # type: ignore[union-attr]
                var_idx = add_local(var)
                limit_idx = add_local(f"__lim_{var}")
                # var = start_expr
                expr(start_expr)
                emit("STORE_LOCAL", var_idx)
                # _limit = stop_expr
                expr(stop_expr)
                emit("STORE_LOCAL", limit_idx)
                # loop_top:
                loop_top = len(instructions)
                emit("LOAD_LOCAL", var_idx)
                emit("LOAD_LOCAL", limit_idx)
                # Compile-time decision on direction. Unknown step → assume
                # positive (matches Python's most common case); the
                # eligibility check accepts only literals so this is rare.
                if step_value is not None and step_value < 0:
                    emit("GT")
                else:
                    emit("LT")
                jif = emit("JUMP_IF_FALSE", 0)
                for s in node.body:
                    stmt(s)
                # var = var + step
                emit("LOAD_LOCAL", var_idx)
                expr(step_expr)
                emit("ADD")
                emit("STORE_LOCAL", var_idx)
                emit("JUMP", loop_top)
                patch_target(jif, len(instructions))
            elif isinstance(node, ast.Expr):
                expr(node.value)
                emit("POP")
            elif isinstance(node, ast.Pass):
                pass
            else:
                raise NotImplementedError(f"stmt {type(node).__name__}")

        for s in fn.body:
            stmt(s)
        # Implicit `return None`
        emit("LOAD_CONST", add_const(None))
        emit("RETURN")

        return [tuple(p) for p in instructions], consts, locals_

    # ── runtime emitter ──

    def runtime_source(self) -> str:
        """Emit the VM interpreter as a Python source snippet, with opcodes
        wired to the (random) numbers chosen at construction time."""
        op = self.op
        vm = self._vm_name
        return (
            "import builtins as _b\n"
            f"def {vm}(code, consts, args, globs):\n"
            "    stack = []\n"
            "    locals_ = list(args)\n"
            "    ip = 0\n"
            "    L = len(code)\n"
            "    while ip < L:\n"
            "        oc, ar = code[ip]; ip += 1\n"
            f"        if oc == {op['LOAD_CONST']}: stack.append(consts[ar])\n"
            f"        elif oc == {op['LOAD_LOCAL']}:\n"
            "            while ar >= len(locals_): locals_.append(None)\n"
            "            stack.append(locals_[ar])\n"
            f"        elif oc == {op['STORE_LOCAL']}:\n"
            "            while ar >= len(locals_): locals_.append(None)\n"
            "            locals_[ar] = stack.pop()\n"
            f"        elif oc == {op['LOAD_GLOBAL']}:\n"
            "            nm = consts[ar]\n"
            "            if nm in globs: stack.append(globs[nm])\n"
            "            else: stack.append(getattr(_b, nm))\n"
            f"        elif oc == {op['ADD']}: b = stack.pop(); a = stack.pop(); stack.append(a + b)\n"
            f"        elif oc == {op['SUB']}: b = stack.pop(); a = stack.pop(); stack.append(a - b)\n"
            f"        elif oc == {op['MUL']}: b = stack.pop(); a = stack.pop(); stack.append(a * b)\n"
            f"        elif oc == {op['DIV']}: b = stack.pop(); a = stack.pop(); stack.append(a / b)\n"
            f"        elif oc == {op['FLOORDIV']}: b = stack.pop(); a = stack.pop(); stack.append(a // b)\n"
            f"        elif oc == {op['MOD']}: b = stack.pop(); a = stack.pop(); stack.append(a % b)\n"
            f"        elif oc == {op['POW']}: b = stack.pop(); a = stack.pop(); stack.append(a ** b)\n"
            f"        elif oc == {op['NEG']}: stack.append(-stack.pop())\n"
            f"        elif oc == {op['NOT']}: stack.append(not stack.pop())\n"
            f"        elif oc == {op['EQ']}: b = stack.pop(); a = stack.pop(); stack.append(a == b)\n"
            f"        elif oc == {op['NE']}: b = stack.pop(); a = stack.pop(); stack.append(a != b)\n"
            f"        elif oc == {op['LT']}: b = stack.pop(); a = stack.pop(); stack.append(a < b)\n"
            f"        elif oc == {op['GT']}: b = stack.pop(); a = stack.pop(); stack.append(a > b)\n"
            f"        elif oc == {op['LE']}: b = stack.pop(); a = stack.pop(); stack.append(a <= b)\n"
            f"        elif oc == {op['GE']}: b = stack.pop(); a = stack.pop(); stack.append(a >= b)\n"
            f"        elif oc == {op['JUMP']}: ip = ar\n"
            f"        elif oc == {op['JUMP_IF_FALSE']}:\n"
            "            if not stack.pop(): ip = ar\n"
            f"        elif oc == {op['JUMP_IF_TRUE']}:\n"
            "            if stack.pop(): ip = ar\n"
            f"        elif oc == {op['CALL']}:\n"
            "            fn = stack.pop()\n"
            "            ca = [stack.pop() for _ in range(ar)][::-1]\n"
            "            stack.append(fn(*ca))\n"
            f"        elif oc == {op['RETURN']}: return stack.pop()\n"
            f"        elif oc == {op['POP']}: stack.pop()\n"
            f"        elif oc == {op['DUP']}: stack.append(stack[-1])\n"
            "    return None\n"
        )

    @property
    def vm_name(self) -> str:
        return self._vm_name


# ═══════════════════════════════════════════
# ─── PYTHON OBFUSCATOR (AST-based) ───
# ═══════════════════════════════════════════

class PythonObfuscator(ast.NodeTransformer):
    """AST-based Python obfuscator. Guarantees syntactically valid output."""

    def __init__(self, cfg: ObfConfig) -> None:
        super().__init__()
        self.cfg = cfg
        self.rng = random.Random(cfg.seed)
        self.mangler = NameMangler(cfg.name_style, cfg.seed)
        self.reserved = RESERVED["python"]
        self._user_names: Set[str] = set()
        self._class_attrs: Set[str] = set()  # methods + self.X assignments
        self._in_fstring: int = 0
        self._vm: Optional[PythonVM] = PythonVM(self.rng) if cfg.virtualize else None
        self._vm_blobs: List[Tuple[str, str, List[Tuple[int, int]], List[Any]]] = []
        self._virtualized_count: int = 0

    def obfuscate(self, source: str) -> str:
        tree = ast.parse(source)

        if self.cfg.virtualize:
            tree = self._virtualize(tree)

        self._collect_names(tree)

        if self.cfg.strip_docstrings:
            self._strip_docstrings(tree)

        new_tree = self.visit(tree)
        ast.fix_missing_locations(new_tree)
        output = ast.unparse(new_tree)

        if self.cfg.string_array:
            output = self._extract_string_array(output)

        if self.cfg.virtualize and self._vm_blobs:
            output = self._build_vm_prelude() + "\n" + output

        if self.cfg.anti_debug:
            output = self._anti_debug() + "\n" + output

        if self.cfg.compress:
            compressed = zlib.compress(output.encode())
            b64 = base64.b64encode(compressed).decode()
            output = f'import zlib,base64;exec(zlib.decompress(base64.b64decode("{b64}")).decode())'

        return output

    # ── Virtualization ──

    def _virtualize(self, tree: ast.AST) -> ast.AST:
        """Replace eligible top-level function bodies with VM dispatch calls.

        Bytecode/const arrays are stored on `self` and emitted in the prelude
        *after* mangling, so any LOAD_GLOBAL constants that name user functions
        can be rewritten to their mangled equivalents."""
        assert self._vm is not None
        vm = self._vm
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and vm.can_virtualize(node):
                try:
                    instructions, consts, _locals = vm.compile_function(node)
                except NotImplementedError:
                    continue
                self._virtualized_count += 1
                tag = "".join(self.rng.choice("abcdef0123456789") for _ in range(8))
                bc_name = f"_BC_{tag}"
                k_name = f"_K_{tag}"
                # Reserve VM-related names so the mangler leaves them alone
                self.reserved.update({bc_name, k_name, vm.vm_name})
                self._vm_blobs.append((bc_name, k_name, instructions, consts))

                args_list = ast.List(
                    elts=[ast.Name(id=a.arg, ctx=ast.Load()) for a in node.args.args],
                    ctx=ast.Load(),
                )
                call = ast.Call(
                    func=ast.Name(id=vm.vm_name, ctx=ast.Load()),
                    args=[
                        ast.Name(id=bc_name, ctx=ast.Load()),
                        ast.Name(id=k_name, ctx=ast.Load()),
                        args_list,
                        ast.Call(func=ast.Name(id="globals", ctx=ast.Load()),
                                 args=[], keywords=[]),
                    ],
                    keywords=[],
                )
                node.body = [ast.Return(value=call)]
        return tree

    def _build_vm_prelude(self) -> str:
        """Emit the VM interpreter + per-function bytecode arrays, with
        LOAD_GLOBAL string constants patched to match the post-mangling
        identifier names. The patched names are NFKC-normalised because
        Python normalises identifiers at parse time but does not normalise
        string literals — so the runtime `globals()` key matches the bytecode
        constant only if both are in the same form."""
        import unicodedata
        assert self._vm is not None
        parts: List[str] = [self._vm.runtime_source()]
        name_map = self.mangler.map  # original → mangled
        for bc_name, k_name, instructions, consts in self._vm_blobs:
            patched = [
                (unicodedata.normalize("NFKC", name_map[c])
                 if isinstance(c, str) and c in name_map else c)
                for c in consts
            ]
            parts.append(f"{bc_name} = {instructions!r}")
            parts.append(f"{k_name} = {patched!r}")
        return "\n".join(parts)

    def _collect_names(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._user_names.add(node.name)
                for arg in node.args.args + node.args.kwonlyargs:
                    self._user_names.add(arg.arg)
                if node.args.vararg:
                    self._user_names.add(node.args.vararg.arg)
                if node.args.kwarg:
                    self._user_names.add(node.args.kwarg.arg)
            elif isinstance(node, ast.ClassDef):
                self._user_names.add(node.name)
                # Collect class-defined method names and self.X assignments
                for item in ast.walk(node):
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._class_attrs.add(item.name)
                    elif (isinstance(item, ast.Attribute)
                          and isinstance(item.ctx, ast.Store)
                          and isinstance(item.value, ast.Name)
                          and item.value.id == "self"):
                        self._class_attrs.add(item.attr)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                self._user_names.add(node.id)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                self._user_names.update(node.names)

    def _strip_docstrings(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if (node.body and isinstance(node.body[0], ast.Expr)
                        and isinstance(node.body[0].value, ast.Constant)
                        and isinstance(node.body[0].value.value, str)):
                    node.body.pop(0)
                    if not node.body:
                        node.body.append(ast.Pass())

    # ── Visitors ──

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if self.cfg.mangle_names and node.id in self._user_names:
            node.id = self.mangler.mangle(node.id, self.reserved)
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        if self.cfg.mangle_names and node.name in self._user_names:
            node.name = self.mangler.mangle(node.name, self.reserved)
        if self.cfg.mangle_names:
            for arg in node.args.args + node.args.kwonlyargs:
                if arg.arg in self._user_names:
                    arg.arg = self.mangler.mangle(arg.arg, self.reserved)
            if node.args.vararg and node.args.vararg.arg in self._user_names:
                node.args.vararg.arg = self.mangler.mangle(node.args.vararg.arg, self.reserved)
            if node.args.kwarg and node.args.kwarg.arg in self._user_names:
                node.args.kwarg.arg = self.mangler.mangle(node.args.kwarg.arg, self.reserved)

        self.generic_visit(node)

        if self.cfg.control_flow_flatten:
            node.body = self._flatten_body(node.body)

        if self.cfg.dead_code and self.rng.random() < self.cfg.dead_code_density:
            node.body = self._dead_code_nodes() + node.body
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        if self.cfg.mangle_names and node.name in self._user_names:
            node.name = self.mangler.mangle(node.name, self.reserved)
        self.generic_visit(node)
        return node

    def visit_Global(self, node: ast.Global) -> ast.AST:
        if self.cfg.mangle_names:
            node.names = [self.mangler.mangle(name, self.reserved) if name in self._user_names else name for name in node.names]
        return node

    def visit_Nonlocal(self, node: ast.Nonlocal) -> ast.AST:
        if self.cfg.mangle_names:
            node.names = [self.mangler.mangle(name, self.reserved) if name in self._user_names else name for name in node.names]
        return node

    def visit_Import(self, node: ast.Import) -> ast.AST:
        for alias in node.names:
            self.reserved.add(alias.name)
            if alias.asname:
                self.reserved.add(alias.asname)
        return node

    def visit_ImportFrom(self, node: ast.ImportFrom) -> ast.AST:
        if node.module:
            self.reserved.add(node.module)
        for alias in node.names:
            self.reserved.add(alias.name)
            if alias.asname:
                self.reserved.add(alias.asname)
        return node

    def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
        """Only mangle attributes defined inside user classes (methods + self.X)."""
        self.generic_visit(node)
        if (self.cfg.mangle_names
                and node.attr in self._class_attrs
                and node.attr not in self.reserved):
            node.attr = self.mangler.mangle(node.attr, self.reserved)
        return node

    def visit_JoinedStr(self, node: ast.JoinedStr) -> ast.AST:
        self._in_fstring += 1
        self.generic_visit(node)
        self._in_fstring -= 1
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if self._in_fstring:
            return node
        val = node.value
        if self.cfg.encode_integers and isinstance(val, int) and not isinstance(val, bool) and abs(val) >= 2:
            return self._encode_int_node(val)
        if self.cfg.encode_strings and isinstance(val, str) and len(val) >= 3:
            return self._encode_str_node(val)
        return node

    def visit_BinOp(self, node: ast.BinOp) -> ast.AST:
        self.generic_visit(node)
        if self.cfg.mba_encoding and isinstance(node.left, ast.Name) and isinstance(node.right, ast.Name):
            if isinstance(node.op, ast.Add):
                return mba_encode_add(node.left, node.right, self.rng)
            if isinstance(node.op, ast.Sub):
                return mba_encode_sub(node.left, node.right, self.rng)
        return node

    def visit_Module(self, node: ast.Module) -> ast.AST:
        self.generic_visit(node)
        if self.cfg.dead_code and self.rng.random() < self.cfg.dead_code_density:
            node.body = self._dead_code_nodes() + node.body
        return node

    # ── Control Flow Flattening ──

    def _flatten_body(self, body: List[ast.stmt]) -> List[ast.stmt]:
        if len(body) < 2:
            return body

        hoisted: List[ast.stmt] = []
        to_flatten: List[ast.stmt] = []
        for i, stmt in enumerate(body):
            if i == 0 and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                hoisted.append(stmt)
            elif isinstance(stmt, (ast.Global, ast.Nonlocal)):
                hoisted.append(stmt)
            else:
                to_flatten.append(stmt)

        if len(to_flatten) < 2:
            return body

        chunks: List[List[ast.stmt]] = []
        i = 0
        while i < len(to_flatten):
            chunk_size = self.rng.randint(1, 3)
            chunks.append(to_flatten[i:i+chunk_size])
            i += chunk_size

        state_var = self.mangler._gen()
        states = self.rng.sample(range(1, 100000), len(chunks) + 1)
        end_state = states[-1]

        branches = []
        for idx, chunk in enumerate(chunks):
            next_state = states[idx + 1]
            new_chunk = list(chunk)
            new_chunk.append(ast.Assign(
                targets=[ast.Name(id=state_var, ctx=ast.Store())],
                value=ast.Constant(value=next_state)
            ))
            branches.append((states[idx], new_chunk))

        branches.append((end_state, [ast.Break()]))
        self.rng.shuffle(branches)

        cur_if: Optional[ast.If] = None
        for state_val, chunk_stmts in reversed(branches):
            test = ast.Compare(
                left=ast.Name(id=state_var, ctx=ast.Load()),
                ops=[ast.Eq()],
                comparators=[ast.Constant(value=state_val)]
            )
            cur_if = ast.If(test=test, body=chunk_stmts, orelse=[cur_if] if cur_if else [])

        init_state = ast.Assign(
            targets=[ast.Name(id=state_var, ctx=ast.Store())],
            value=ast.Constant(value=states[0])
        )

        while_loop = ast.While(
            test=ast.Constant(value=True),
            body=[cur_if] if cur_if else [],
            orelse=[]
        )

        return hoisted + [init_state, while_loop]

    # ── Dead Code (AST nodes — no indentation bugs possible) ──

    def _dead_code_nodes(self) -> List[ast.stmt]:
        pred = opaque_predicate(False, "python", self.rng) if self.cfg.opaque_predicates else f"{self.rng.randint(100,999)}=={self.rng.randint(1000,9999)}"
        choice = self.rng.randint(0, 2)
        if choice == 0:
            code = f"if {pred}:\n {self.mangler._gen()}={self.rng.randint(0,65535)}"
        elif choice == 1:
            code = f"try:\n {self.mangler._gen()}={self.rng.randint(0,65535)}\nexcept Exception:\n pass"
        else:
            v1, v2 = self.mangler._gen(), self.mangler._gen()
            code = f"{v1}=lambda {v2}:{v2}^{self.rng.randint(0,65535)}"
        try:
            nodes = ast.parse(code).body
            for n in nodes:
                ast.fix_missing_locations(n)
            return nodes
        except SyntaxError:
            return []

    # ── Integer Encoding (AST) ──

    def _encode_int_node(self, n: int) -> ast.expr:
        r = self.rng.randint(0, 2)
        if r == 0:
            a = self.rng.randint(1, 1000)
            return ast.BinOp(left=ast.Constant(value=n + a), op=ast.Sub(), right=ast.Constant(value=a))
        if r == 1:
            s = self.rng.randint(1, 4)
            b = n >> s
            rem = n - (b << s)
            return ast.BinOp(
                left=ast.BinOp(left=ast.Constant(value=b), op=ast.LShift(), right=ast.Constant(value=s)),
                op=ast.Add(), right=ast.Constant(value=rem))
        a = self.rng.randint(2, 50)
        q = n // a
        rem = n - a * q
        return ast.BinOp(
            left=ast.BinOp(left=ast.Constant(value=a), op=ast.Mult(), right=ast.Constant(value=q)),
            op=ast.Add(), right=ast.Constant(value=rem))

    # ── String Encoding (AST) ──

    def _encode_str_node(self, s: str) -> ast.expr:
        m = _pick_method(self.cfg.string_method, ["b64", "hex", "chr", "xor"], self.rng)

        if m == "b64":
            enc = base64.b64encode(s.encode()).decode()
            return ast.Call(
                func=ast.Attribute(
                    value=ast.Call(
                        func=ast.Attribute(
                            value=ast.Call(func=ast.Name(id="__import__", ctx=ast.Load()),
                                          args=[ast.Constant(value="base64")], keywords=[]),
                            attr="b64decode", ctx=ast.Load()),
                        args=[ast.Constant(value=enc)], keywords=[]),
                    attr="decode", ctx=ast.Load()),
                args=[], keywords=[])

        if m == "hex":
            h = s.encode().hex()
            return ast.Call(
                func=ast.Attribute(
                    value=ast.Call(
                        func=ast.Attribute(
                            value=ast.Name(id="bytes", ctx=ast.Load()),
                            attr="fromhex", ctx=ast.Load()),
                        args=[ast.Constant(value=h)], keywords=[]),
                    attr="decode", ctx=ast.Load()),
                args=[], keywords=[])

        if m == "chr":
            ords = [ord(c) for c in s]
            return ast.Call(
                func=ast.Attribute(value=ast.Constant(value=""), attr="join", ctx=ast.Load()),
                args=[ast.GeneratorExp(
                    elt=ast.Call(func=ast.Name(id="chr", ctx=ast.Load()),
                                args=[ast.Name(id="_c", ctx=ast.Load())], keywords=[]),
                    generators=[ast.comprehension(
                        target=ast.Name(id="_c", ctx=ast.Store()),
                        iter=ast.List(elts=[ast.Constant(value=o) for o in ords], ctx=ast.Load()),
                        ifs=[], is_async=0)])],
                keywords=[])

        # xor
        key = self.rng.randint(1, 254)
        xored = [ord(c) ^ key for c in s]
        return ast.Call(
            func=ast.Attribute(value=ast.Constant(value=""), attr="join", ctx=ast.Load()),
            args=[ast.GeneratorExp(
                elt=ast.Call(func=ast.Name(id="chr", ctx=ast.Load()),
                             args=[ast.BinOp(left=ast.Name(id="_c", ctx=ast.Load()),
                                             op=ast.BitXor(), right=ast.Constant(value=key))],
                             keywords=[]),
                generators=[ast.comprehension(
                    target=ast.Name(id="_c", ctx=ast.Store()),
                    iter=ast.List(elts=[ast.Constant(value=x) for x in xored], ctx=ast.Load()),
                    ifs=[], is_async=0)])],
            keywords=[])

    # ── String Array Extraction ──

    def _extract_string_array(self, code: str) -> str:
        pattern = re.compile(r"""(?<![fFbBrRuU])('[^'\\\n]{3,}(?:\\.[^'\\\n]*)*'|"[^"\\\n]{3,}(?:\\.[^"\\\n]*)*")""")
        strings: List[str] = []
        PH = "___STRARR___"

        def replacer(m: re.Match) -> str:
            strings.append(m.group(0)[1:-1])
            return f'"{PH}{len(strings)-1}{PH}"'

        modified = pattern.sub(replacer, code)
        if not strings:
            return code

        rotation = self.rng.randint(1, len(strings))
        rotated = strings[rotation:] + strings[:rotation]
        n = len(strings)
        encoded = ",".join(repr(s) for s in rotated)
        decl = f"_sArr=[{encoded}]\ndef _sRot(i):return _sArr[(i+{rotation})%{n}]\n"

        for i in range(n):
            modified = modified.replace(f'"{PH}{i}{PH}"', f"_sRot({i})")
        return decl + modified

    @staticmethod
    def _anti_debug() -> str:
        return ("import sys as _s\n"
                "if hasattr(_s,'gettrace') and _s.gettrace() is not None:\n"
                "    _s.exit(1)\n"
                "try:\n"
                "    import dis as _d;_d.dis=lambda *a,**k:None\n"
                "except Exception:\n"
                "    pass")


# ═══════════════════════════════════════════
# ─── JS/GO OBFUSCATOR (Token-based) ───
# ═══════════════════════════════════════════

class TokenObfuscator(ABC):
    """Token-based obfuscator. Transformations only touch the correct token types."""

    def __init__(self, cfg: ObfConfig, lang: str) -> None:
        self.cfg = cfg
        self.lang = lang
        self.rng = random.Random(cfg.seed)
        self.mangler = NameMangler(cfg.name_style, cfg.seed)
        self.reserved = RESERVED.get(lang, set())
        self.tokenizer = Tokenizer(lang)

    def obfuscate(self, source: str) -> str:
        tokens = self.tokenizer.tokenize(source)
        user_names = self._collect_names(tokens)

        if self.cfg.strip_comments:
            tokens = [t for t in tokens if t.kind not in ("COMMENT_LINE", "COMMENT_BLOCK")]

        if self.cfg.mangle_names:
            # Skip mangling when the preceding non-whitespace token is `.` or
            # `->` — those positions are member/field references, not the
            # declared variable, and renaming them changes program meaning
            # (e.g. C designated initializers, JS property access, Go field
            # access). The declaration site itself is never preceded by `.`
            # so this still mangles every binding.
            for i, t in enumerate(tokens):
                if t.kind == "NAME" and t.value in user_names:
                    j = i - 1
                    while j >= 0 and tokens[j].kind in ("SPACE", "NEWLINE"):
                        j -= 1
                    if j >= 0 and tokens[j].kind == "OTHER" and tokens[j].value in (".", "->"):
                        # Special case: chained `->` is actually two tokens `-` `>`.
                        # Cheap check above already covers the common `.` case.
                        continue
                    # Handle `->` which our tokenizer emits as two OTHER tokens.
                    if (j >= 1
                            and tokens[j].kind == "OTHER" and tokens[j].value == ">"
                            and tokens[j-1].kind == "OTHER" and tokens[j-1].value == "-"):
                        continue
                    t.value = self.mangler.mangle(t.value, self.reserved)

        if self.cfg.encode_strings:
            in_import = False
            in_import_block = False
            for t in tokens:
                if t.kind == "NAME" and t.value == "import":
                    in_import = True
                elif in_import and t.kind == "OTHER" and t.value == "(":
                    in_import_block = True
                elif in_import_block and t.kind == "OTHER" and t.value == ")":
                    in_import = False
                    in_import_block = False
                elif in_import and not in_import_block and t.kind == "NEWLINE":
                    in_import = False
                elif t.kind == "STRING" and len(t.value) > 4 and not in_import:
                    t.value = self._encode_string(t.value)

        if self.cfg.encode_integers:
            for t in tokens:
                if t.kind == "NUMBER" and t.value.isdigit() and int(t.value) >= 10:
                    t.value = self._encode_int(int(t.value))

        output = Tokenizer.join(tokens)

        if self.cfg.dead_code:
            output = self._inject_dead_code(output)

        ad = self._anti_debug_snippet() if self.cfg.anti_debug else None
        if ad:
            output = ad + "\n" + output

        if self.cfg.compress:
            output = self._compress(output)

        return output

    @abstractmethod
    def _collect_names(self, tokens: List[Token]) -> Set[str]: ...
    @abstractmethod
    def _encode_string(self, token_value: str) -> str: ...
    @abstractmethod
    def _encode_int(self, n: int) -> str: ...
    @abstractmethod
    def _inject_dead_code(self, code: str) -> str: ...
    @abstractmethod
    def _anti_debug_snippet(self) -> Optional[str]: ...
    @abstractmethod
    def _compress(self, code: str) -> str: ...


class JSObfuscator(TokenObfuscator):
    def __init__(self, cfg: ObfConfig) -> None:
        super().__init__(cfg, "javascript")

    def _collect_names(self, tokens: List[Token]) -> Set[str]:
        names: Set[str] = set()
        prev_kw: Optional[str] = None
        for t in tokens:
            if t.kind == "NAME":
                if prev_kw in ("var", "let", "const", "function", "class"):
                    names.add(t.value)
                prev_kw = t.value
            elif t.kind not in ("SPACE", "NEWLINE"):
                prev_kw = None
        return names

    def _encode_string(self, tv: str) -> str:
        if tv[0] == "`":
            return tv
        inner = tv[1:-1]
        if len(inner) < 3:
            return tv
        m = _pick_method(self.cfg.string_method, ["b64", "hex", "chr", "xor"], self.rng)
        if m == "b64":
            return f'atob("{base64.b64encode(inner.encode()).decode()}")'
        if m == "hex":
            return '"' + "".join(f"\\x{b:02x}" for b in inner.encode()) + '"'
        if m == "chr":
            return f'String.fromCharCode({",".join(str(ord(c)) for c in inner)})'
        key = self.rng.randint(1, 254)
        xored = ",".join(str(ord(c) ^ key) for c in inner)
        return f'[{xored}].map(c=>String.fromCharCode(c^{key})).join("")'

    def _encode_int(self, n: int) -> str:
        a = self.rng.randint(1, 1000)
        return f"({n + a}-{a})"

    def _inject_dead_code(self, code: str) -> str:
        lines = code.split("\n")
        result: List[str] = []
        for line in lines:
            result.append(line)
            s = line.strip()
            if not s or s.endswith("{") or s.endswith("}"):
                continue
            if self.rng.random() < self.cfg.dead_code_density:
                pad = " " * (len(line) - len(line.lstrip()))
                cond = opaque_predicate(False, "javascript", self.rng) if self.cfg.opaque_predicates else f"{self.rng.randint(100,999)}==={self.rng.randint(1000,9999)}"
                result.append(f"{pad}if({cond}){{let {self.mangler._gen()}={self.rng.randint(0,65535)};}}") # noqa
        return "\n".join(result)

    def _anti_debug_snippet(self) -> Optional[str]:
        return ("(function(){try{const _=Function.prototype.constructor;"
                "Function.prototype.constructor=function(){if(arguments[0]&&"
                "arguments[0].includes('debugger'))return function(){};"
                "return _.apply(this,arguments)};"
                "setInterval(function(){(function(){return false;})"
                "['constructor']('debugger')['call']()},50)}catch(e){}})();")

    def _compress(self, code: str) -> str:
        return f'eval(atob("{base64.b64encode(code.encode()).decode()}"))'


class GoObfuscator(TokenObfuscator):
    def __init__(self, cfg: ObfConfig) -> None:
        super().__init__(cfg, "go")

    def _collect_names(self, tokens: List[Token]) -> Set[str]:
        names: Set[str] = set()
        prev: Optional[str] = None
        for t in tokens:
            if t.kind == "NAME":
                if prev in ("func", "var", "type"):
                    names.add(t.value)
                prev = t.value
            elif t.kind == "OTHER" and t.value in (":","="):
                if prev == ":":
                    prev = ":="
                else:
                    prev = t.value
            elif t.kind not in ("SPACE", "NEWLINE"):
                prev = None
        return names

    def _encode_string(self, tv: str) -> str:
        if tv.startswith("`"):
            return tv
        inner = tv[1:-1]
        if len(inner) < 3:
            return tv
        m = _pick_method(self.cfg.string_method, ["hex", "chr", "xor"], self.rng)
        if m in ("b64", "hex"):
            return '"' + "".join(f"\\x{b:02x}" for b in inner.encode()) + '"'
        if m == "chr":
            return f'string([]byte{{{",".join(str(ord(c)) for c in inner)}}})'
        key = self.rng.randint(1, 254)
        xored = ",".join(str(ord(c) ^ key) for c in inner)
        return f"func()string{{b:=[]byte{{{xored}}};for i:=range b{{b[i]^={key}}};return string(b)}}()"

    def _encode_int(self, n: int) -> str:
        a = self.rng.randint(1, 1000)
        return f"({n + a}-{a})"

    def _inject_dead_code(self, code: str) -> str:
        lines = code.split("\n")
        result: List[str] = []
        depth = 0
        in_func = False
        for line in lines:
            s = line.strip()
            
            if "{" in line:
                depth += line.count("{")
                if s.startswith("func "):
                    in_func = True
            if "}" in line:
                depth -= line.count("}")
                if depth <= 0:
                    in_func = False

            if not s or s.endswith("{") or s.endswith("}"):
                result.append(line)
                continue
                
            if in_func and depth > 0 and self.rng.random() < self.cfg.dead_code_density:
                pad = "\t" * max(1, (len(line) - len(line.lstrip())) // 4)
                cond = opaque_predicate(False, "go", self.rng) if self.cfg.opaque_predicates else f"{self.rng.randint(100,999)}=={self.rng.randint(1000,9999)}"
                v = self.mangler._gen()
                result.append(f"{pad}if {cond} {{\n{pad}\t{v}:={self.rng.randint(0,65535)}\n{pad}\t_={v}\n{pad}}}")
            
            result.append(line)
            
        return "\n".join(result)

    def _anti_debug_snippet(self) -> Optional[str]:
        return None

    def _compress(self, code: str) -> str:
        return code



class CFamilyObfuscator(TokenObfuscator):
    """Real token-based obfuscator for C, C++, C#, and Java.

    Identifies declared identifiers via conservative heuristics (type/qualifier
    keyword followed by NAME followed by `(`/`=`/`;`/`,`/`[`/`<`). Skips anything
    ambiguous to guarantee the output still compiles.
    """

    # Keywords that legitimately precede a declared identifier across C-family
    TYPE_KEYWORDS: Set[str] = {
        # Primitives shared by most C-family languages
        "int","char","float","double","void","long","short","unsigned","signed",
        "bool","auto","static","extern","const","register","volatile","struct",
        "union","enum","typedef","inline","restrict",
        # C++ extras
        "class","public","private","protected","virtual","explicit","namespace",
        "template","typename","constexpr","mutable","thread_local","friend",
        "wchar_t","char16_t","char32_t","decltype",
        # C# / Java extras
        "final","abstract","synchronized","transient","native","package",
        "interface","implements","extends","readonly","sealed","internal",
        "delegate","event","record","partial","async","override","var","string",
        "object","decimal","uint","ulong","ushort","sbyte","byte","dynamic",
        # Java specific common types
        "String","Integer","Boolean","Double","Float","Long","Short","Byte",
        "Character","Object","Number",
        # Common stdint
        "size_t","ssize_t","ptrdiff_t","intptr_t","uintptr_t",
        "int8_t","int16_t","int32_t","int64_t",
        "uint8_t","uint16_t","uint32_t","uint64_t",
    }
    DECL_FOLLOW: Set[str] = {"(", ";", "=", ",", "[", "<", ":"}

    def __init__(self, cfg: ObfConfig, lang: str) -> None:
        super().__init__(cfg, lang)

    def _meaningful(self, tokens: List[Token]) -> List[Tuple[int, Token]]:
        return [(i, t) for i, t in enumerate(tokens)
                if t.kind not in ("SPACE", "NEWLINE")]

    def _collect_names(self, tokens: List[Token]) -> Set[str]:
        names: Set[str] = set()
        mt = self._meaningful(tokens)
        for j in range(1, len(mt) - 1):
            _, t = mt[j]
            if t.kind != "NAME":
                continue
            if t.value in self.reserved or t.value in self.TYPE_KEYWORDS:
                continue
            if t.value.startswith("__"):  # leave compiler/library names alone
                continue
            _, prev = mt[j - 1]
            _, nxt = mt[j + 1]

            prev_is_type = (
                prev.kind == "NAME" and (
                    prev.value in self.TYPE_KEYWORDS
                    or prev.value in self.reserved and prev.value not in (
                        "return","if","while","for","switch","case","do","else",
                        "break","continue","goto","sizeof","new","delete","throw",
                        "catch","try","this","super","null","true","false",
                    )
                )
            )
            # Handle pointer/ref qualifiers between type and name: `T* name`, `T& name`
            if not prev_is_type and prev.kind == "OTHER" and prev.value in ("*", "&"):
                k = j - 2
                while k >= 0 and mt[k][1].kind == "OTHER" and mt[k][1].value in ("*", "&"):
                    k -= 1
                if k >= 0:
                    p2 = mt[k][1]
                    prev_is_type = (
                        p2.kind == "NAME" and p2.value in self.TYPE_KEYWORDS
                    )

            next_is_decl_suffix = (
                nxt.kind == "OTHER" and nxt.value in self.DECL_FOLLOW
            )
            if prev_is_type and next_is_decl_suffix:
                names.add(t.value)
        return names

    def _encode_string(self, tv: str) -> str:
        if not tv.startswith('"') or not tv.endswith('"') or len(tv) < 3:
            return tv
        inner = tv[1:-1]
        if len(inner) < 3:
            return tv
        try:
            raw = bytes(inner, "utf-8").decode("unicode_escape").encode("latin-1")
        except (UnicodeDecodeError, UnicodeEncodeError):
            return tv
        return '"' + "".join(f"\\x{b:02x}" for b in raw) + '"'

    def _encode_int(self, n: int) -> str:
        r = self.rng.randint(0, 2)
        if r == 0:
            a = self.rng.randint(1, 1000)
            return f"({n + a}-{a})"
        if r == 1:
            k = self.rng.randint(1, max(n, 2))
            return f"({n ^ k}^{k})"
        s = self.rng.randint(1, 4)
        return f"(({n << s})>>{s})"

    def _inject_dead_code(self, code: str) -> str:
        if self.cfg.dead_code_density <= 0:
            return code
        lines = code.split("\n")
        result: List[str] = []
        depth = 0
        for line in lines:
            stripped = line.strip()
            result.append(line)
            depth += line.count("{") - line.count("}")
            if (depth > 0 and stripped.endswith(";")
                    and not stripped.startswith("#")
                    and not stripped.startswith("//")
                    and not stripped.startswith("import ")
                    and not stripped.startswith("using ")
                    and self.rng.random() < self.cfg.dead_code_density):
                pad = line[: len(line) - len(line.lstrip())]
                v = self.mangler._gen().lstrip("_")
                a = self.rng.randint(2, 99)
                # Mathematically false predicate, language-agnostic
                cond = f"(({a}*{a})==({a*a + 1}))"
                val = self.rng.randint(0, 65535)
                result.append(
                    f"{pad}if ({cond}) {{ int _{v} = {val}; (void)_{v}; }}"
                )
        return "\n".join(result)

    def _anti_debug_snippet(self) -> Optional[str]:
        # ptrace(PTRACE_TRACEME) returns -1 if the process is already being
        # ptraced (gdb/strace attach). Common Linux anti-debug. Only meaningful
        # for C/C++ on Linux — skip for Java/C# (no portable equivalent).
        if self.lang not in ("c", "cpp"):
            return None
        return (
            "#include <sys/ptrace.h>\n"
            "#include <stdlib.h>\n"
            "__attribute__((constructor)) static void _sn_ad(void){\n"
            "    if (ptrace(PTRACE_TRACEME, 0, 1, 0) == -1) { _Exit(1); }\n"
            "}\n"
        )

    def _compress(self, code: str) -> str:
        return code


# Backwards-compatible alias
CLikeObfuscator = CFamilyObfuscator


class AsmObfuscator(TokenObfuscator):
    """Token-based assembly obfuscator. Only mangles local labels (the ones
    starting with `.` or `_`) and adds equivalent integer expressions for
    immediate operands. Keeps real registers and standard mnemonics intact."""

    def __init__(self, cfg: ObfConfig) -> None:
        super().__init__(cfg, "assembly")

    def _collect_names(self, tokens: List[Token]) -> Set[str]:
        names: Set[str] = set()
        # In assembly, identifiers used as labels typically appear at the
        # start of a line followed by ':'. Collect those.
        i = 0
        while i < len(tokens):
            t = tokens[i]
            if t.kind == "NAME" and t.value not in self.reserved:
                # peek forward: skip space, look for ':'
                j = i + 1
                while j < len(tokens) and tokens[j].kind == "SPACE":
                    j += 1
                if (j < len(tokens) and tokens[j].kind == "OTHER"
                        and tokens[j].value == ":"):
                    # Only mangle locals (start with '.' or '_'), keep globals
                    if t.value.startswith(".") or t.value.startswith("_"):
                        names.add(t.value)
            i += 1
        return names

    def _encode_string(self, tv: str) -> str:
        return tv

    def _encode_int(self, n: int) -> str:
        if abs(n) < 2:
            return str(n)
        a = self.rng.randint(1, 100)
        return f"({n + a}-{a})"

    def _inject_dead_code(self, code: str) -> str:
        return code

    def _anti_debug_snippet(self) -> Optional[str]:
        return None

    def _compress(self, code: str) -> str:
        return code

# ═══════════════════════════════════════════
# ─── SYNTAX CONVERTER (experimental) ───
# ═══════════════════════════════════════════

def syntax_convert(source: str, from_lang: str, to_lang: str) -> str:
    """EXPERIMENTAL: Basic syntax conversion. NOT a real transpiler."""
    if from_lang == to_lang:
        return source
    if from_lang == "python" and to_lang == "javascript":
        return _py_to_js(source)
    if from_lang == "javascript" and to_lang == "python":
        return _js_to_py(source)
    if from_lang == "python" and to_lang == "go":
        return _py_to_go(source)
    return source


def _py_line_to_js(line: str) -> str:
    l = line.replace("self.", "this.").replace(".append(", ".push(").replace("print(", "console.log(")
    l = re.sub(r'f"([^"]*)"', lambda m: "`" + re.sub(r'\{([^}]+)\}', r'${\1}', m.group(1)) + "`", l)
    l = re.sub(r"f'([^']*)'", lambda m: "`" + re.sub(r'\{([^}]+)\}', r'${\1}', m.group(1)) + "`", l)
    return l


def _py_to_js(source: str) -> str:
    lines = source.split("\n")
    result: List[str] = ["// Syntax-converted from Python (experimental)\n"]
    indent_stack: List[int] = []

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip()) if stripped else 0
        pad = " " * indent

        if stripped:
            while indent_stack and indent <= indent_stack[-1]:
                indent_stack.pop()
                result.append(" " * (indent_stack[-1] if indent_stack else 0) + "}")

        if not stripped:
            result.append("")
            i += 1; continue

        if stripped == 'if __name__ == "__main__":':
            i += 1
            while i < len(lines) and lines[i].strip():
                result.append(_py_line_to_js(lines[i].strip()) + ";")
                i += 1
            break

        if stripped.startswith("#"):
            result.append(pad + "//" + stripped[1:]); i += 1; continue

        m = re.match(r'^class\s+(\w+)(?:\(([^)]*)\))?:', stripped)
        if m:
            ext = f" extends {m.group(2)}" if m.group(2) and m.group(2) != "object" else ""
            result.append(f"{pad}class {m.group(1)}{ext} {{")
            indent_stack.append(indent); i += 1; continue

        if re.match(r'^def\s+__init__\s*\(self', stripped):
            args = re.search(r'\(self,?\s*(.*?)\)\s*:', stripped).group(1)
            result.append(f"{pad}constructor({args}) {{")
            indent_stack.append(indent); i += 1; continue

        m = re.match(r'^def\s+(\w+)\s*\(self,?\s*(.*?)\)\s*:', stripped)
        if m:
            result.append(f"{pad}{m.group(1)}({m.group(2)}) {{")
            indent_stack.append(indent); i += 1; continue

        m = re.match(r'^def\s+(\w+)\s*\(([^)]*)\)\s*:', stripped)
        if m:
            result.append(f"{pad}function {m.group(1)}({m.group(2)}) {{")
            indent_stack.append(indent); i += 1; continue

        m = re.match(r'^for\s+(\w+)\s+in\s+(.*?):', stripped)
        if m:
            result.append(f"{pad}for (const {m.group(1)} of {_py_line_to_js(m.group(2))}) {{")
            indent_stack.append(indent); i += 1; continue

        m = re.match(r'^while\s+(.*?):', stripped)
        if m:
            cond = "true" if m.group(1) == "True" else _py_line_to_js(m.group(1))
            result.append(f"{pad}while ({cond}) {{")
            indent_stack.append(indent); i += 1; continue

        if stripped.startswith("if ") and stripped.endswith(":"):
            result.append(f"{pad}if ({_py_line_to_js(stripped[3:-1])}) {{")
            indent_stack.append(indent); i += 1; continue
        if stripped.startswith("elif ") and stripped.endswith(":"):
            result.append(f"{pad}}} else if ({_py_line_to_js(stripped[5:-1])}) {{")
            i += 1; continue
        if stripped == "else:":
            result.append(f"{pad}}} else {{"); i += 1; continue
        if stripped == "try:":
            result.append(f"{pad}try {{"); indent_stack.append(indent); i += 1; continue
        if re.match(r'^except\s*', stripped) and stripped.endswith(":"):
            result.append(f"{pad}}} catch (e) {{"); i += 1; continue
        if stripped.startswith("return "):
            result.append(f"{pad}{_py_line_to_js(stripped)};"); i += 1; continue

        l = _py_line_to_js(line)
        ls = l.strip()
        if ls and not ls.endswith("{") and not ls.endswith("}") and not ls.startswith("//"):
            if re.match(r'^\s+\w+\s*=\s*', l) and "this." not in l:
                l = re.sub(r'^(\s+)(\w+)(\s*=)', r'\1const \2\3', l, count=1)
            elif re.match(r'^\w+\s*=\s*', l):
                l = re.sub(r'^(\w+)(\s*=)', r'const \1\2', l, count=1)
            result.append(l.rstrip() + ";")
        else:
            result.append(l)
        i += 1

    while indent_stack:
        indent_stack.pop(); result.append("}")

    return "\n".join(result)


def _js_line_to_py(line: str) -> str:
    l = line.replace("this.", "self.").replace("console.log(", "print(").replace(".push(", ".append(")
    l = re.sub(r'\bnew\s+', '', l)
    l = re.sub(r'\b(?:const|let|var)\s+', '', l)
    l = re.sub(r';\s*$', '', l)
    l = l.rstrip().rstrip("{")
    l = re.sub(r'`([^`]*)`', lambda m: 'f"' + re.sub(r'\$\{([^}]+)\}', r'{\1}', m.group(1)) + '"', l)
    return l


def _js_to_py(source: str) -> str:
    lines = source.split("\n")
    result: List[str] = ["# Syntax-converted from JavaScript (experimental)\n"]

    for line in lines:
        stripped = line.strip()
        indent = len(line) - len(line.lstrip()) if stripped else 0
        pad = " " * indent

        if not stripped:
            result.append(""); continue
        if stripped in ("}", "};", ");"):
            continue
        if stripped.startswith("//"):
            result.append(f"{pad}#{stripped[2:]}"); continue

        m = re.match(r'^class\s+(\w+)(?:\s+extends\s+(\w+))?\s*\{?', stripped)
        if m:
            ext = f"({m.group(2)})" if m.group(2) else ""
            result.append(f"{pad}class {m.group(1)}{ext}:"); continue
        if stripped.startswith("constructor("):
            args = re.search(r'constructor\((.*?)\)', stripped).group(1)
            result.append(f"{pad}def __init__(self{', ' + args if args else ''}):"); continue

        m = re.match(r'for\s*\(\s*(?:const|let|var)\s+(\w+)\s+of\s+(.*?)\)\s*\{?', stripped)
        if m:
            result.append(f"{pad}for {m.group(1)} in {m.group(2)}:"); continue

        m = re.match(r'^(?:async\s+)?function\s+(\w+)\s*\(([^)]*)\)', stripped)
        if m:
            result.append(f"{pad}def {m.group(1)}({m.group(2)}):"); continue

        m = re.match(r'^(\w+)\s*\(([^)]*)\)\s*\{?\s*$', stripped)
        if m and indent > 0:
            result.append(f"{pad}def {m.group(1)}(self{', ' + m.group(2) if m.group(2) else ''}):"); continue

        m = re.match(r'if\s*\((.*)\)\s*\{?$', stripped)
        if m:
            result.append(f"{pad}if {m.group(1)}:"); continue
        m = re.match(r'}\s*else\s+if\s*\((.*)\)\s*\{?', stripped)
        if m:
            result.append(f"{pad}elif {m.group(1)}:"); continue
        if stripped in ("} else {", "else {"):
            result.append(f"{pad}else:"); continue

        result.append(_js_line_to_py(line))

    return "\n".join(result)


def _py_to_go(source: str) -> str:
    lines = source.split("\n")
    result: List[str] = ['package main\n\nimport "fmt"\n']
    indent_stack: List[int] = []

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip()) if stripped else 0
        pad = "\t" * max(indent // 4, 0)

        if stripped:
            while indent_stack and indent <= indent_stack[-1]:
                indent_stack.pop()
                result.append("\t" * max((indent_stack[-1] if indent_stack else 0) // 4, 0) + "}")

        if not stripped:
            result.append(""); i += 1; continue
        if stripped.startswith("#"):
            result.append(f"{pad}//{stripped[1:]}"); i += 1; continue
        if stripped == 'if __name__ == "__main__":':
            result.append("func main() {"); indent_stack.append(indent); i += 1; continue

        m = re.match(r'^def\s+(\w+)\s*\(([^)]*)\)\s*:', stripped)
        if m:
            params = [a.strip() for a in m.group(2).split(",") if a.strip() and a.strip() != "self"]
            args = ", ".join(f"{a} interface{{}}" for a in params)
            result.append(f"{pad}func {m.group(1)}({args}) interface{{}} {{")
            indent_stack.append(indent); i += 1; continue

        if stripped.startswith("print("):
            inner = re.search(r'print\((.*)\)', stripped).group(1)
            result.append(f"{pad}fmt.Println({inner})"); i += 1; continue

        m = re.match(r'^for\s+(\w+)\s+in\s+(.*?):', stripped)
        if m:
            result.append(f"{pad}for _, {m.group(1)} := range {m.group(2)} {{")
            indent_stack.append(indent); i += 1; continue

        if stripped.startswith("if ") and stripped.endswith(":"):
            result.append(f"{pad}if {stripped[3:-1]} {{")
            indent_stack.append(indent); i += 1; continue
        if stripped.startswith("return "):
            result.append(f"{pad}{stripped}"); i += 1; continue

        l = re.sub(r'^(\s*)(\w+)\s*=\s*', r'\1\2 := ', line)
        result.append(l); i += 1

    while indent_stack:
        indent_stack.pop(); result.append("}")

    return "\n".join(result)


# ═══════════════════════════════════════════
# ─── METRICS & VERIFY ───
# ═══════════════════════════════════════════

class Metrics:
    """Quantify how thoroughly a source has been obfuscated.

    Scores are intentionally heuristic: there is no perfect numeric measure of
    obfuscation strength, but these metrics surface useful signals — entropy
    delta, identifier transformation rate, size growth — that correlate with
    reverse-engineering difficulty."""

    _ID_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

    @classmethod
    def compute(cls, original: str, obfuscated: str) -> Dict[str, Any]:
        from collections import Counter
        import math

        def entropy(s: str) -> float:
            if not s:
                return 0.0
            counts = Counter(s)
            n = len(s)
            return -sum((c / n) * math.log2(c / n) for c in counts.values() if c)

        ids_orig = cls._ID_RE.findall(original)
        ids_obf = cls._ID_RE.findall(obfuscated)
        set_orig = set(ids_orig)
        set_obf = set(ids_obf)

        ho = entropy(original)
        hb = entropy(obfuscated)
        os_ = len(original.encode())
        ns = len(obfuscated.encode())

        # How many identifiers from the original have been removed?
        removed = sum(1 for ident in set_orig if ident not in obfuscated)
        identifier_transform_rate = removed / max(len(set_orig), 1)

        return {
            "lines": [original.count("\n") + 1, obfuscated.count("\n") + 1],
            "bytes": [os_, ns],
            "size_ratio": round(ns / max(os_, 1), 2),
            "entropy": [round(ho, 3), round(hb, 3)],
            "entropy_delta": round(hb - ho, 3),
            "unique_identifiers": [len(set_orig), len(set_obf)],
            "avg_identifier_length": [
                round(sum(len(i) for i in set_orig) / max(len(set_orig), 1), 2),
                round(sum(len(i) for i in set_obf) / max(len(set_obf), 1), 2),
            ],
            "identifier_transform_rate": round(identifier_transform_rate, 3),
            "obfuscation_score": cls._score(
                identifier_transform_rate, ho, hb, os_, ns, obfuscated
            ),
        }

    @staticmethod
    def _score(
        rate: float, ho: float, hb: float, os_: int, ns: int, obfuscated: str
    ) -> int:
        score = 0
        score += int(40 * rate)
        if ho > 0:
            score += max(0, min(20, int(20 * (hb - ho) / ho)))
        if os_ > 0:
            g = ns / os_
            score += 20 if g > 1.8 else 10 if g > 1.3 else 5 if g > 1.05 else 0
        for marker, pts in (
            ("base64", 5), ("fromhex", 5), ("chr(", 3), ("atob(", 5),
            ("zlib.decompress", 5), ("_vm_", 15), ("_sRot", 5),
        ):
            if marker in obfuscated:
                score += pts
        return min(100, score)

    @staticmethod
    def format(m: Dict[str, Any]) -> str:
        ol, nl = m["lines"]
        ob, nb = m["bytes"]
        eo, ee = m["entropy"]
        io, ie = m["unique_identifiers"]
        ao, ae = m["avg_identifier_length"]
        return (
            f"  lines:                  {ol} -> {nl}\n"
            f"  bytes:                  {ob} -> {nb}  ({m['size_ratio']}x)\n"
            f"  shannon entropy:        {eo} -> {ee}  (Δ {m['entropy_delta']:+.3f})\n"
            f"  unique identifiers:     {io} -> {ie}\n"
            f"  avg identifier length:  {ao} -> {ae}\n"
            f"  identifier transform:   {m['identifier_transform_rate']*100:.1f}%\n"
            f"  obfuscation score:      {m['obfuscation_score']}/100"
        )


def verify_equivalence(
    original: str, obfuscated: str, lang: str, timeout: float = 15.0
) -> Tuple[bool, str]:
    """Run both versions and compare stdout + return code. Returns
    (passed, message). Only meaningful for languages with a local runner."""
    import subprocess
    import tempfile

    runners: Dict[str, List[str]] = {
        "python": ["python3"],
        "javascript": ["node"],
        "go": ["go", "run"],
    }
    if lang not in runners:
        return False, f"verification not supported for {lang}"

    ext = LANG_EXTENSIONS.get(lang, ".txt")
    with tempfile.TemporaryDirectory() as td:
        op = Path(td) / f"orig{ext}"
        bp = Path(td) / f"obf{ext}"
        op.write_text(original)
        bp.write_text(obfuscated)
        try:
            ro = subprocess.run(
                runners[lang] + [str(op)],
                capture_output=True, text=True, timeout=timeout,
            )
            rb = subprocess.run(
                runners[lang] + [str(bp)],
                capture_output=True, text=True, timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return False, "timeout"
        except FileNotFoundError as e:
            return False, f"runner not found ({e.filename})"

    if ro.returncode != rb.returncode:
        return False, (
            f"exit code differs (orig={ro.returncode}, obf={rb.returncode})\n"
            f"orig stderr: {ro.stderr[-200:]}\nobf stderr: {rb.stderr[-200:]}"
        )
    if ro.stdout != rb.stdout:
        return False, (
            f"stdout differs\n"
            f"orig: {ro.stdout[:200]!r}\nobf:  {rb.stdout[:200]!r}"
        )
    return True, f"stdout match ({len(ro.stdout)} bytes)"


# ═══════════════════════════════════════════
# ─── ORCHESTRATOR ───
# ═══════════════════════════════════════════

def obfuscate(source: str, lang: str, cfg: ObfConfig, target_lang: Optional[str] = None) -> str:
    if target_lang and target_lang != lang:
        source = syntax_convert(source, lang, target_lang)
        lang = target_lang

    if lang == "python":
        return PythonObfuscator(cfg).obfuscate(source)
    elif lang == "javascript":
        return JSObfuscator(cfg).obfuscate(source)
    elif lang == "go":
        return GoObfuscator(cfg).obfuscate(source)
    elif lang in ("c", "cpp", "csharp", "java"):
        return CFamilyObfuscator(cfg, lang).obfuscate(source)
    elif lang == "assembly":
        return AsmObfuscator(cfg).obfuscate(source)
    return source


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

C = Colors


def banner() -> None:
    print(f"""{C.ORANGE}{C.BOLD}
  ┌──────────────────────────────────────────────┐
  │  🐌 SnailObfuscator v3.1 CLI                │
  │  AST + bytecode VM (py) • Token (js/go/c++) │
  │  10 techniques • 8 langs • polymorphic      │
  └──────────────────────────────────────────────┘{C.RESET}
""")


def detect_lang(path: Path) -> Optional[str]:
    return EXT_TO_LANG.get(path.suffix.lower())


def print_stats(original: str, obfuscated: str, elapsed: float, path: str,
                transpiled: bool = False, target_lang: str = "") -> None:
    ol = original.count("\n") + 1
    nl = obfuscated.count("\n") + 1
    os_ = len(original.encode())
    ns = len(obfuscated.encode())
    ratio = ((ns / os_) - 1) * 100 if os_ > 0 else 0
    rc = C.ORANGE if ratio > 0 else C.CYAN
    print(f"  {C.DIM}├─{C.RESET} {C.BOLD}{path}{C.RESET}")
    print(f"  {C.DIM}│  {C.RESET}📏 {ol} → {nl} lines  📦 {os_/1024:.1f}K → {ns/1024:.1f}K  ⏱ {elapsed:.1f}ms  {rc}{ratio:+.0f}%{C.RESET}")
    if transpiled:
        print(f"  {C.DIM}│  {C.PINK}↗ Syntax-converted → {target_lang} (experimental){C.RESET}")


def process_file(input_path: Path, output_path: Path, lang: str, cfg: ObfConfig,
                 target_lang: Optional[str] = None, quiet: bool = False,
                 show_metrics: bool = False, metrics_json: bool = False,
                 do_verify: bool = False) -> bool:
    try:
        source = input_path.read_text(encoding="utf-8")
    except Exception as e:
        print(f"  {C.RED}✗ Read error: {e}{C.RESET}"); return False

    start = time.perf_counter()
    try:
        result = obfuscate(source, lang, cfg, target_lang)
    except Exception as e:
        print(f"  {C.RED}✗ Obfuscation error: {e}{C.RESET}"); return False
    elapsed = (time.perf_counter() - start) * 1000

    out_ext = LANG_EXTENSIONS.get(target_lang or lang, input_path.suffix)
    out_file = output_path / (input_path.stem + ".obf" + out_ext) if output_path.is_dir() else output_path
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(result, encoding="utf-8")

    if not quiet:
        print_stats(source, result, elapsed, str(out_file), bool(target_lang and target_lang != lang), target_lang or "")

    if metrics_json:
        m = Metrics.compute(source, result)
        m["input"] = str(input_path)
        m["output"] = str(out_file)
        m["lang"] = target_lang or lang
        m["elapsed_ms"] = round(elapsed, 2)
        # One JSON object per line — friendly to log pipelines and `jq -s`.
        sys.stdout.write(json.dumps(m) + "\n")
    elif show_metrics:
        m = Metrics.compute(source, result)
        print(f"  {C.DIM}│  {C.CYAN}metrics:{C.RESET}")
        for ln in Metrics.format(m).splitlines():
            print(f"  {C.DIM}│{C.RESET}  {ln}")

    if do_verify:
        v_lang = target_lang or lang
        passed, msg = verify_equivalence(source, result, v_lang)
        marker = f"{C.GREEN}✓ verify pass{C.RESET}" if passed else f"{C.RED}✗ verify fail{C.RESET}"
        if not metrics_json:
            print(f"  {C.DIM}│  {C.RESET}{marker}: {msg}")
        if not passed:
            return False
    return True


def watch_mode(input_dir: Path, output_dir: Path, lang: Optional[str], cfg: ObfConfig,
               target_lang: Optional[str], extensions: List[str], quiet: bool,
               show_metrics: bool = False, metrics_json: bool = False,
               do_verify: bool = False) -> None:
    print(f"\n  {C.CYAN}👁 Watching {input_dir} for changes...{C.RESET}")
    print(f"  {C.DIM}   Extensions: {', '.join(extensions)}  •  Ctrl+C to stop{C.RESET}\n")

    mtimes: Dict[str, float] = {}
    for ext in extensions:
        for f in input_dir.rglob(f"*{ext}"):
            mtimes[str(f)] = f.stat().st_mtime

    try:
        while True:
            changed: List[Path] = []
            for ext in extensions:
                for f in input_dir.rglob(f"*{ext}"):
                    fp = str(f)
                    mt = f.stat().st_mtime
                    if fp not in mtimes or mtimes[fp] < mt:
                        mtimes[fp] = mt
                        changed.append(f)
            for f in changed:
                file_lang = lang or detect_lang(f)
                if not file_lang: continue
                rel = f.relative_to(input_dir)
                out = output_dir / rel.parent
                print(f"  {C.DIM}[{time.strftime('%H:%M:%S')}]{C.RESET} {C.GREEN}⚡{C.RESET} {f.name}")
                process_file(f, out, file_lang, cfg, target_lang, quiet,
                             show_metrics=show_metrics,
                             metrics_json=metrics_json,
                             do_verify=do_verify)
            time.sleep(1)
    except KeyboardInterrupt:
        print(f"\n  {C.DIM}Stopped.{C.RESET}")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="snailobfuscator",
        description="🐌 SnailObfuscator v3.1 — Multi-language obfuscation engine (Python/JS/Go/C/C++/C#/Java/asm)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
        presets:
          light     Name mangling + comment stripping
          medium    + string encoding + dead code (20%%)
          heavy     + integer encoding + anti-debug + MBA + opaque predicates
          paranoid  + string array + homoglyphs + control-flow flatten + VM
          fortress  Everything maxed + compression

        architecture:
          Python         ast.NodeTransformer + polymorphic bytecode VM
          JS / Go        Token-based (strings/comments never mangled)
          C / C++ / C#   Token-based with declaration heuristic (output compiles)
          Java           Token-based with declaration heuristic
          Assembly       Token-based (mangles only local labels)

        modes:
          --metrics      Print obfuscation metrics (entropy, score, growth)
          --verify       Run original + obfuscated, diff stdout (py/js/go)
          --watch        Re-obfuscate on file change
          --quiet        Suppress banner and stats (for CI)

        examples:
          %(prog)s -i script.py -o out.py --preset medium
          %(prog)s -i app.py --preset paranoid --metrics --verify
          %(prog)s -i hello.c --preset medium
          %(prog)s -i math.py --virtualize --mangle --name-style homoglyph
          %(prog)s -d ./src -o ./dist --preset heavy -r --watch
          cat main.py | %(prog)s --lang python --preset light -q
        """))

    LANG_CHOICES = ["python", "javascript", "go", "c", "cpp", "csharp", "java", "assembly"]

    io = parser.add_argument_group("input/output")
    io.add_argument("-i", "--input", type=Path, help="Input file (or read from stdin if omitted)")
    io.add_argument("-d", "--dir", type=Path, help="Input directory (batch mode)")
    io.add_argument("-o", "--output", type=Path, help="Output file or directory")
    io.add_argument("-r", "--recursive", action="store_true", help="Recurse into subdirectories (batch mode)")

    lg = parser.add_argument_group("language")
    lg.add_argument("-l", "--lang", choices=LANG_CHOICES,
                    help="Source language (auto-detected from file extension)")
    lg.add_argument("--target", choices=LANG_CHOICES,
                    help="Syntax-convert to target language before obfuscating (experimental)")

    parser.add_argument("-p", "--preset", choices=["light", "medium", "heavy", "paranoid", "fortress"],
                        help="Obfuscation preset (default: medium)")

    tech = parser.add_argument_group("techniques")
    tech.add_argument("--mangle", action="store_true", default=None,
                      help="Mangle user-defined identifiers")
    tech.add_argument("--no-mangle", action="store_true",
                      help="Disable name mangling (overrides preset)")
    tech.add_argument("--name-style", choices=["hex", "il", "oo", "homoglyph"],
                      help="Style for mangled names (hex: _0x001a, il: _Il1IlI1, oo: _O0oO0Oo, homoglyph: Unicode lookalikes)")
    tech.add_argument("--encode-strings", action="store_true", default=None,
                      help="Encode string literals")
    tech.add_argument("--no-encode-strings", action="store_true",
                      help="Disable string encoding (overrides preset)")
    tech.add_argument("--string-method", choices=["random", "b64", "hex", "chr", "xor"],
                      help="String encoding method")
    tech.add_argument("--encode-integers", action="store_true", default=None,
                      help="Transform integer literals into equivalent arithmetic expressions")
    tech.add_argument("--dead-code", action="store_true", default=None,
                      help="Inject unreachable code blocks")
    tech.add_argument("--dead-density", type=float,
                      help="Dead-code injection probability per insertion point (0.0–1.0)")
    tech.add_argument("--opaque-predicates", action="store_true", default=None,
                      help="Use mathematically-complex always-false conditions for dead code")
    tech.add_argument("--mba", action="store_true", default=None,
                      help="Mixed Boolean-Arithmetic encoding on +/- between variables (Python only)")
    tech.add_argument("--string-array", action="store_true", default=None,
                      help="Extract all strings into a rotated array with an accessor function")
    tech.add_argument("--control-flow-flatten", action="store_true", default=None,
                      help="Flatten function bodies into a state-machine while-loop (Python only)")
    tech.add_argument("--virtualize", action="store_true", default=None,
                      help="Compile eligible Python functions to a polymorphic bytecode VM")
    tech.add_argument("--anti-debug", action="store_true", default=None,
                      help="Inject runtime debugger detection (Python/JS)")
    tech.add_argument("--compress", action="store_true", default=None,
                      help="Wrap output in a self-extracting compressed payload (Python/JS)")
    tech.add_argument("--strip-comments", action="store_true", default=None,
                      help="Remove comments from the output")
    tech.add_argument("--strip-docstrings", action="store_true", default=None,
                      help="Remove docstrings from the output (Python only)")
    tech.add_argument("--seed", type=int,
                      help="Random seed for reproducible (non-polymorphic) output")

    modes = parser.add_argument_group("modes")
    modes.add_argument("-w", "--watch", action="store_true",
                       help="Watch input for changes and re-obfuscate automatically")
    modes.add_argument("-q", "--quiet", action="store_true",
                       help="Suppress banner and progress output")
    modes.add_argument("--metrics", action="store_true",
                       help="Print obfuscation metrics (entropy, score, identifier transform rate)")
    modes.add_argument("--metrics-json", action="store_true",
                       help="Emit metrics as one JSON object per file (machine-readable, suppresses --metrics)")
    modes.add_argument("--verify", action="store_true",
                       help="Run original and obfuscated, compare stdout/exit code (py/js/go)")

    args = parser.parse_args()

    # JSON output mode must keep stdout free of ANSI and prose so the caller
    # can pipe directly into jq/log pipelines. Imply --quiet.
    if args.metrics_json:
        args.quiet = True

    if not args.quiet:
        banner()

    cfg = ObfConfig.from_preset(args.preset) if args.preset else ObfConfig.from_preset("medium")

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
        "control_flow_flatten": args.control_flow_flatten,
        "virtualize": args.virtualize,
        "anti_debug": args.anti_debug,
        "compress": args.compress,
        "strip_comments": args.strip_comments,
        "strip_docstrings": args.strip_docstrings,
        "seed": args.seed,
    }
    for k, v in overrides.items():
        if v is not None:
            setattr(cfg, k, v)

    if not args.quiet:
        preset_name = args.preset or "medium"
        active = [k for k, v in cfg.__dict__.items() if v is True]
        print(f"  {C.DIM}Preset:{C.RESET} {C.BOLD}{preset_name}{C.RESET}  {C.DIM}Techniques:{C.RESET} {', '.join(active)}")
        print(f"  {C.DIM}Engine:{C.RESET} AST+VM(py) · Token(js/go/c/cpp/cs/java/asm)")
        if args.target:
            print(f"  {C.PINK}Syntax-convert → {args.target} (experimental){C.RESET}")
        print()

    # Default extension set when --lang isn't supplied — covers every language
    # the engine can detect, in priority order.
    DEFAULT_EXTS = [".py", ".js", ".go", ".c", ".cpp", ".cs", ".java", ".asm"]

    if args.watch:
        wd = args.dir or (args.input.parent if args.input else Path("."))
        od = args.output or wd / "obfuscated"
        exts = [LANG_EXTENSIONS.get(args.lang, ".py")] if args.lang else DEFAULT_EXTS
        watch_mode(wd, od, args.lang, cfg, args.target, exts, args.quiet,
                   show_metrics=args.metrics, metrics_json=args.metrics_json, do_verify=args.verify)
        return

    if args.dir:
        input_dir, output_dir = args.dir, args.output or args.dir / "obfuscated"
        output_dir.mkdir(parents=True, exist_ok=True)
        exts = [LANG_EXTENSIONS.get(args.lang)] if args.lang else DEFAULT_EXTS
        glob_fn = input_dir.rglob if args.recursive else input_dir.glob
        files: List[Path] = []
        for ext in exts:
            files.extend(glob_fn(f"*{ext}"))
        if not files:
            print(f"  {C.RED}No files found in {input_dir}{C.RESET}"); sys.exit(1)
        print(f"  {C.BOLD}Processing {len(files)} files...{C.RESET}\n")
        ok, t0 = 0, time.perf_counter()
        for f in sorted(files):
            fl = args.lang or detect_lang(f)
            if not fl: continue
            if process_file(f, output_dir / f.relative_to(input_dir).parent, fl, cfg, args.target, args.quiet,
                            show_metrics=args.metrics, metrics_json=args.metrics_json, do_verify=args.verify):
                ok += 1
        print(f"\n  {C.GREEN}✓ {ok}/{len(files)} obfuscated{C.RESET} {C.DIM}({(time.perf_counter()-t0)*1000:.0f}ms){C.RESET}")
        print(f"  {C.DIM}Output: {output_dir}{C.RESET}\n")
        return

    if not args.input:
        if not sys.stdin.isatty():
            source = sys.stdin.read()
            lang = args.lang or "python"
            print(obfuscate(source, lang, cfg, args.target))
            return
        parser.print_help(); sys.exit(1)

    if not args.input.exists():
        print(f"  {C.RED}✗ File not found: {args.input}{C.RESET}"); sys.exit(1)

    lang = args.lang or detect_lang(args.input)
    if not lang:
        print(f"  {C.RED}✗ Unknown extension {args.input.suffix}. Use --lang{C.RESET}"); sys.exit(1)

    out_path = args.output or args.input.with_suffix(f".obf{LANG_EXTENSIONS.get(args.target or lang, args.input.suffix)}")
    process_file(args.input, out_path, lang, cfg, args.target, args.quiet,
                 show_metrics=args.metrics, metrics_json=args.metrics_json, do_verify=args.verify)
    if not args.quiet:
        print(f"\n  {C.GREEN}✓ Done{C.RESET}\n")


if __name__ == "__main__":
    main()
