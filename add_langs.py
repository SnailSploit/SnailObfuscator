import sys

def main():
    with open('snailobfuscator.py', 'r') as f:
        content = f.read()

    # 1. Update LANG_EXTENSIONS
    content = content.replace(
        'LANG_EXTENSIONS: Dict[str, str] = {"python": ".py", "javascript": ".js", "go": ".go"}',
        'LANG_EXTENSIONS: Dict[str, str] = {"python": ".py", "javascript": ".js", "go": ".go", "c": ".c", "cpp": ".cpp", "csharp": ".cs", "java": ".java", "assembly": ".asm"}'
    )

    # 2. Update RESERVED dict with empty sets
    content = content.replace(
        '"go": {',
        '"c": set(), "cpp": set(), "csharp": set(), "java": set(), "assembly": set(),\n    "go": {'
    )

    # 3. Add Tokenizer Patterns
    patterns_to_add = '''
    _CLIKE_PATTERNS: List[Tuple[str, str]] = [
        ("COMMENT_BLOCK", r"/\\*[\\s\\S]*?\\*/"),
        ("COMMENT_LINE",  r"//[^\\n]*"),
        ("STRING",        r'"(?:[^"\\\\]|\\\\.)*"'),
        ("CHAR",          r"'(?:[^'\\\\]|\\\\.)*'"),
        ("NUMBER",        r"0[xX][0-9a-fA-F]+|\\d+(?:\\.\\d*)?(?:[eE][+-]?\\d+)?f?d?l?L?U?u?"),
        ("PREPROCESSOR",  r"^[ \\t]*#[^\\n]*"),
        ("NAME",          r"[a-zA-Z_][a-zA-Z0-9_]*"),
        ("NEWLINE",       r"\\n"),
        ("SPACE",         r"[ \\t\\r]+"),
        ("OTHER",         r"."),
    ]

    _ASM_PATTERNS: List[Tuple[str, str]] = [
        ("COMMENT_LINE",  r";[^\\n]*"),
        ("STRING",        r'"(?:[^"\\\\]|\\\\.)*"'),
        ("NUMBER",        r"0[xX][0-9a-fA-F]+|\\d+"),
        ("NAME",          r"[a-zA-Z_\\.][a-zA-Z0-9_\\.]*"),
        ("NEWLINE",       r"\\n"),
        ("SPACE",         r"[ \\t\\r]+"),
        ("OTHER",         r"."),
    ]
'''
    content = content.replace('    def __init__(self, lang: str) -> None:', patterns_to_add + '\n    def __init__(self, lang: str) -> None:')

    init_replace = '''        patterns = self._JS_PATTERNS if lang == "javascript" else self._GO_PATTERNS'''
    init_new = '''        if lang == "javascript": patterns = self._JS_PATTERNS
        elif lang == "go": patterns = self._GO_PATTERNS
        elif lang in ("c", "cpp", "csharp", "java"): patterns = self._CLIKE_PATTERNS
        elif lang == "assembly": patterns = self._ASM_PATTERNS
        else: patterns = self._JS_PATTERNS'''
    content = content.replace(init_replace, init_new)

    # 4. Add CLikeObfuscator and AsmObfuscator
    obfuscators = '''
class CLikeObfuscator(TokenObfuscator):
    def __init__(self, cfg: ObfConfig, lang: str) -> None:
        super().__init__(cfg, lang)
    def _collect_names(self, tokens: List[Token]) -> Set[str]: return set()
    def _encode_string(self, tv: str) -> str: return tv
    def _encode_int(self, n: int) -> str:
        a = self.rng.randint(1, 1000)
        return f"({n + a}-{a})"
    def _inject_dead_code(self, code: str) -> str: return code
    def _anti_debug_snippet(self) -> Optional[str]: return None
    def _compress(self, code: str) -> str: return code

class AsmObfuscator(TokenObfuscator):
    def __init__(self, cfg: ObfConfig) -> None:
        super().__init__(cfg, "assembly")
    def _collect_names(self, tokens: List[Token]) -> Set[str]: return set()
    def _encode_string(self, tv: str) -> str: return tv
    def _encode_int(self, n: int) -> str: return str(n)
    def _inject_dead_code(self, code: str) -> str: return code
    def _anti_debug_snippet(self) -> Optional[str]: return None
    def _compress(self, code: str) -> str: return code

# ═══════════════════════════════════════════
# ─── SYNTAX CONVERTER (experimental) ───'''
    content = content.replace('# ═══════════════════════════════════════════\n# ─── SYNTAX CONVERTER (experimental) ───', obfuscators)

    # 5. Orchestrator
    orch = '''    elif lang == "go":
        return GoObfuscator(cfg).obfuscate(source)
    elif lang in ("c", "cpp", "csharp", "java"):
        return CLikeObfuscator(cfg, lang).obfuscate(source)
    elif lang == "assembly":
        return AsmObfuscator(cfg).obfuscate(source)'''
    content = content.replace('    elif lang == "go":\n        return GoObfuscator(cfg).obfuscate(source)', orch)

    # 6. Argparse choices
    content = content.replace('choices=["python", "javascript", "go"]', 'choices=["python", "javascript", "go", "c", "cpp", "csharp", "java", "assembly"]')

    with open('snailobfuscator.py', 'w') as f:
        f.write(content)

if __name__ == '__main__':
    main()
