#!/usr/bin/env python3
"""
SnailObfuscator v1.0 (Refactored)
Professional AST-based Python Obfuscation + Best-Effort Regex for JS/Go.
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
import argparse
import textwrap
from pathlib import Path
from typing import Optional, Any, Set, Dict, List, Union

# ═══════════════════════════════════════════
# ─── CONFIGURATION & PRESETS ───
# ═══════════════════════════════════════════

PRESETS = {
    "light": {
        "mangle_names": True, "encode_strings": False, "encode_integers": False,
        "dead_code": False, "strip_docstrings": True, "anti_debug": False
    },
    "medium": {
        "mangle_names": True, "encode_strings": True, "encode_integers": False,
        "dead_code": True, "strip_docstrings": True, "anti_debug": False
    },
    "heavy": {
        "mangle_names": True, "encode_strings": True, "encode_integers": True,
        "dead_code": True, "strip_docstrings": True, "anti_debug": True
    },
}

# ═══════════════════════════════════════════
# ─── AST UTILITIES (THE REAL ENGINE) ───
# ═══════════════════════════════════════════

class NameGenerator:
    """Generates consistent obfuscated names."""
    def __init__(self, style="hex", seed=None):
        self.style = style
        self.counter = 0
        self.rng = random.Random(seed)
        self.mapping = {}

    def get(self, name: str) -> str:
        if name not in self.mapping:
            self.counter += 1
            if self.style == "hex":
                self.mapping[name] = f"_0x{self.counter:04x}"
            elif self.style == "il":
                chars = "Il1"
                self.mapping[name] = "_" + "".join(self.rng.choice(chars) for _ in range(8))
            else:
                self.mapping[name] = f"_{self.counter}"
        return self.mapping[name]

class PythonTransformer(ast.NodeTransformer):
    """
    Professional AST-based obfuscator for Python.
    Guarantees syntactically valid output.
    """
    def __init__(self, cfg: dict, seed: int = None):
        self.cfg = cfg
        self.rng = random.Random(seed)
        self.namer = NameGenerator(style="hex", seed=seed)
        self.builtin_names = set(dir(__builtins__))
        self.local_scopes = [] # Stack for tracking variable scope

    def _should_mangle(self, name: str) -> bool:
        if not self.cfg.get("mangle_names"): return False
        if name.startswith("__") and name.endswith("__"): return False
        if name in self.builtin_names: return False
        return True

    def visit_FunctionDef(self, node):
        # Mangle function name
        if self._should_mangle(node.name):
            node.name = self.namer.get(node.name)
        
        # Mangle arguments
        for arg in node.args.args:
            if self._should_mangle(arg.arg):
                arg.arg = self.namer.get(arg.arg)

        # Process body
        self.generic_visit(node)
        
        # Dead Code Injection (AST safe)
        if self.cfg.get("dead_code") and self.rng.random() < 0.2:
            junk_val = self.rng.randint(0, 9999)
            junk_var = self.namer.get(f"junk_{junk_val}")
            # Inject: if 1 == 0: var = 123
            dead_node = ast.If(
                test=ast.Compare(
                    left=ast.Constant(value=junk_val),
                    ops=[ast.Eq()],
                    comparators=[ast.Constant(value=junk_val+1)]
                ),
                body=[ast.Assign(
                    targets=[ast.Name(id=junk_var, ctx=ast.Store())],
                    value=ast.Constant(value=junk_val)
                )],
                orelse=[]
            )
            node.body.insert(0, dead_node)
            
        return node

    def visit_Name(self, node):
        if self._should_mangle(node.id):
            node.id = self.namer.get(node.id)
        return node

    def visit_ClassDef(self, node):
        if self._should_mangle(node.name):
            node.name = self.namer.get(node.name)
        self.generic_visit(node)
        return node

    def visit_Constant(self, node):
        # Obfuscate Strings
        if isinstance(node.value, str) and self.cfg.get("encode_strings"):
            if len(node.value) > 2:
                # Transform "string" -> base64.b64decode("...").decode()
                encoded = base64.b64encode(node.value.encode()).decode()
                # Create the AST node for the decoding call
                new_node = ast.Call(
                    func=ast.Attribute(
                        value=ast.Call(
                            func=ast.Attribute(
                                value=ast.Call(
                                    func=ast.Name(id='__import__', ctx=ast.Load()),
                                    args=[ast.Constant(value='base64')],
                                    keywords=[]
                                ),
                                attr='b64decode',
                                ctx=ast.Load()
                            ),
                            args=[ast.Constant(value=encoded)],
                            keywords=[]
                        ),
                        attr='decode',
                        ctx=ast.Load()
                    ),
                    args=[],
                    keywords=[]
                )
                return new_node
        
        # Obfuscate Integers
        if isinstance(node.value, int) and self.cfg.get("encode_integers"):
            if abs(node.value) > 9:
                # Transform 100 -> (50 * 2 + 0)
                a = self.rng.randint(2, 50)
                q = node.value // a
                rem = node.value - (a * q)
                # Create AST structure for math
                new_node = ast.BinOp(
                    left=ast.BinOp(
                        left=ast.Constant(value=a),
                        op=ast.Mult(),
                        right=ast.Constant(value=q)
                    ),
                    op=ast.Add(),
                    right=ast.Constant(value=rem)
                )
                return new_node

        return node

    def visit_Expr(self, node):
        # Remove Docstrings
        if self.cfg.get("strip_docstrings") and isinstance(node.value, ast.Constant):
             if isinstance(node.value.value, str):
                 return None # Removes the node entirely
        return self.generic_visit(node)

# ═══════════════════════════════════════════
# ─── REGEX ENGINES (JS/GO - LEGACY/FRAGILE) ───
# ═══════════════════════════════════════════

class RegexObfuscator:
    """Legacy Regex-based obfuscator for non-Python languages."""
    def __init__(self, lang, cfg, seed):
        self.lang = lang
        self.cfg = cfg
        self.rng = random.Random(seed)
        self.namer = NameGenerator(style="hex", seed=seed)
        self.string_pattern = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"' if lang == "go" else r'(".*?"|\'.*?\')')

    def process(self, code: str) -> str:
        # 1. Strip Comments
        if self.cfg.get("strip_docstrings"): # Reusing this flag for comments
            code = re.sub(r'//.*', '', code)
            code = re.sub(r'/\*.*?\*/', '', code, flags=re.DOTALL)

        # 2. String Encoding (Regex Find-Replace)
        if self.cfg.get("encode_strings"):
            def repl(m):
                s = m.group(1)
                # Remove quotes
                content = s[1:-1]
                if len(content) < 3: return s
                
                if self.lang == "javascript":
                    # Hex encoding
                    hex_str = "".join(f"\\x{ord(c):02x}" for c in content)
                    return f'"{hex_str}"'
                elif self.lang == "go":
                    # Hex byte slice
                    hex_bytes = ",".join(f"0x{ord(c):02x}" for c in content)
                    return f"string([]byte{{{hex_bytes}}})"
                return s
            code = self.string_pattern.sub(repl, code)

        # 3. Simple Name Mangling (Very risky in Regex)
        if self.cfg.get("mangle_names"):
            # Find function names
            if self.lang == "javascript":
                # Look for 'function xyz(' or 'const xyz ='
                funcs = re.findall(r'function\s+(\w+)', code)
                vars_ = re.findall(r'(?:const|let|var)\s+(\w+)\s*=', code)
                targets = set(funcs + vars_)
            elif self.lang == "go":
                # Look for 'func xyz(' or 'var xyz'
                funcs = re.findall(r'func\s+(\w+)', code)
                targets = set(funcs)
                if "main" in targets: targets.remove("main")
            
            # Replace whole words only
            for t in targets:
                obf = self.namer.get(t)
                code = re.sub(r'\b' + re.escape(t) + r'\b', obf, code)

        return code

# ═══════════════════════════════════════════
# ─── MAIN PIPELINE ───
# ═══════════════════════════════════════════

def obfuscate_python(source: str, cfg: dict, seed: int = None) -> str:
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        return f"# Error parsing Python: {e}"

    transformer = PythonTransformer(cfg, seed)
    tree = transformer.visit(tree)
    ast.fix_missing_locations(tree)
    
    try:
        # Convert AST back to source code (Python 3.9+)
        if sys.version_info >= (3, 9):
            obfuscated = ast.unparse(tree)
        else:
            return "# Error: Python 3.9+ required for AST unparsing"
    except Exception as e:
        return f"# Error regenerating code: {e}"

    # Post-processing compression
    if cfg.get("compress"):
        compressed = zlib.compress(obfuscated.encode())
        b64 = base64.b64encode(compressed).decode()
        wrapper = f'import zlib,base64;exec(zlib.decompress(base64.b64decode("{b64}")).decode())'
        return wrapper

    if cfg.get("anti_debug"):
        anti_debug_code = (
            "import sys\n"
            "if hasattr(sys, 'gettrace') and sys.gettrace(): sys.exit()\n"
        )
        obfuscated = anti_debug_code + obfuscated

    return obfuscated

def process_file(input_path: Path, output_path: Path, lang: str, cfg: dict, seed: int):
    print(f"Processing {input_path} ({lang})...")
    
    try:
        source = input_path.read_text(encoding="utf-8")
    except Exception as e:
        print(f"Error reading {input_path}: {e}")
        return

    result = ""
    if lang == "python":
        result = obfuscate_python(source, cfg, seed)
    else:
        # Fallback to regex engine
        engine = RegexObfuscator(lang, cfg, seed)
        result = engine.process(source)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(result, encoding="utf-8")
    print(f"Saved to {output_path}")

# ═══════════════════════════════════════════
# ─── CLI ───
# ═══════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="SnailObfuscator v3.0 - Professional AST Engine")
    parser.add_argument("-i", "--input", type=Path, required=True, help="Input file")
    parser.add_argument("-o", "--output", type=Path, help="Output file")
    parser.add_argument("-l", "--lang", choices=["python", "javascript", "go"], help="Force language")
    parser.add_argument("-p", "--preset", choices=PRESETS.keys(), default="medium", help="Obfuscation level")
    parser.add_argument("--seed", type=int, default=int(time.time()), help="Random seed")
    parser.add_argument("--compress", action="store_true", help="Wrap in zlib loader (Python only)")
    
    args = parser.parse_args()

    # Determine Language
    lang = args.lang
    if not lang:
        ext = args.input.suffix.lower()
        if ext == ".py": lang = "python"
        elif ext == ".js": lang = "javascript"
        elif ext == ".go": lang = "go"
        else:
            print("Cannot detect language. Use -l")
            sys.exit(1)

    # Config
    cfg = PRESETS[args.preset].copy()
    if args.compress: cfg["compress"] = True

    # Output Path
    out = args.output
    if not out:
        out = args.input.with_suffix(f".obf{args.input.suffix}")

    process_file(args.input, out, lang, cfg, args.seed)

if __name__ == "__main__":
    main()