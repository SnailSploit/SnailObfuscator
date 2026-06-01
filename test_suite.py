import unittest
import subprocess
import os
import shutil
import tempfile
from pathlib import Path

from snailobfuscator import (
    obfuscate, ObfConfig, EXT_TO_LANG, LANG_EXTENSIONS, Metrics,
    verify_equivalence, PythonVM,
)


def _have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


class TestSnailObfuscator(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.dir_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def run_and_verify(self, source: str, lang: str, expected_output: str, cfg: ObfConfig):
        ext = LANG_EXTENSIONS[lang]
        orig_file = self.dir_path / f"orig{ext}"
        orig_file.write_text(source)

        obf_source = obfuscate(source, lang, cfg)
        obf_file = self.dir_path / f"obf{ext}"
        obf_file.write_text(obf_source)

        runners = {
            "python": ["python3"],
            "javascript": ["node"],
            "go": ["go", "run"],
        }
        cmd = runners[lang] + [str(obf_file)]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=20)
            self.assertEqual(result.stdout.strip(), expected_output.strip(),
                             f"Output mismatch for {lang} with {cfg}")
        except subprocess.CalledProcessError as e:
            self.fail(f"Execution failed for {lang} with {cfg}. Error: {e.stderr}\n\nCode:\n{obf_source}")

    # ── Core language presets (existing) ──

    def test_python_presets(self):
        source = """
def factorial(n):
    if n == 0: return 1
    return n * factorial(n-1)

if __name__ == "__main__":
    print(factorial(5))
"""
        for preset in ["light", "medium", "heavy", "paranoid", "fortress"]:
            with self.subTest(preset=preset):
                self.run_and_verify(source, "python", "120", ObfConfig.from_preset(preset))

    def test_javascript_presets(self):
        source = """
function factorial(n) {
    if (n === 0) return 1;
    return n * factorial(n-1);
}
console.log(factorial(5));
"""
        # anti-debug uses setInterval which keeps node running; skip presets with it
        for preset in ["light", "medium"]:
            with self.subTest(preset=preset):
                self.run_and_verify(source, "javascript", "120", ObfConfig.from_preset(preset))

    def test_go_presets(self):
        source = """
package main
import "fmt"

func factorial(n int) int {
    if n == 0 {
        return 1
    }
    return n * factorial(n-1)
}

func main() {
    fmt.Println(factorial(5))
}
"""
        for preset in ["light", "medium", "heavy", "paranoid"]:
            with self.subTest(preset=preset):
                self.run_and_verify(source, "go", "120", ObfConfig.from_preset(preset))

    # ── C / C++ / Java / C# (new) ──

    @unittest.skipUnless(_have("gcc"), "gcc not available")
    def test_c_compiles_and_runs(self):
        src = """
#include <stdio.h>

static int square(int x) {
    int result = x * x;
    return result;
}

int main(void) {
    int n = 7;
    printf("%d\\n", square(n));
    return 0;
}
"""
        for preset in ["light", "medium"]:
            with self.subTest(preset=preset):
                cfg = ObfConfig.from_preset(preset)
                obf = obfuscate(src, "c", cfg)
                cfile = self.dir_path / "obf.c"
                cfile.write_text(obf)
                binp = self.dir_path / "obf_bin"
                build = subprocess.run(["gcc", "-o", str(binp), str(cfile)],
                                        capture_output=True, text=True)
                self.assertEqual(build.returncode, 0,
                                 f"gcc failed for {preset}: {build.stderr}\nSource:\n{obf}")
                run = subprocess.run([str(binp)], capture_output=True, text=True, timeout=5)
                self.assertEqual(run.stdout.strip(), "49")
                # Mangling should have actually mangled `square`
                self.assertNotIn("square", obf, f"identifier not mangled in {preset}")

    @unittest.skipUnless(_have("g++"), "g++ not available")
    def test_cpp_compiles_and_runs(self):
        src = """
#include <iostream>

static int triple(int x) {
    int result = x * 3;
    return result;
}

int main() {
    int n = 14;
    std::cout << triple(n) << std::endl;
    return 0;
}
"""
        cfg = ObfConfig.from_preset("medium")
        obf = obfuscate(src, "cpp", cfg)
        cfile = self.dir_path / "obf.cpp"
        cfile.write_text(obf)
        binp = self.dir_path / "obf_bin"
        build = subprocess.run(["g++", "-o", str(binp), str(cfile)],
                                capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, f"g++ failed: {build.stderr}\nSource:\n{obf}")
        run = subprocess.run([str(binp)], capture_output=True, text=True, timeout=5)
        self.assertEqual(run.stdout.strip(), "42")

    @unittest.skipUnless(_have("javac") and _have("java"), "javac/java not available")
    def test_java_compiles_and_runs(self):
        src = """
public class Hello {
    static int triple(int x) {
        int result = x * 3;
        return result;
    }

    public static void main(String[] args) {
        int n = 14;
        System.out.println(triple(n));
    }
}
"""
        cfg = ObfConfig.from_preset("light")  # encoding strings in Java would also work
        obf = obfuscate(src, "java", cfg)
        jfile = self.dir_path / "Hello.java"
        jfile.write_text(obf)
        build = subprocess.run(["javac", str(jfile)], capture_output=True, text=True,
                                cwd=str(self.dir_path))
        self.assertEqual(build.returncode, 0, f"javac failed: {build.stderr}\nSource:\n{obf}")
        run = subprocess.run(["java", "Hello"], capture_output=True, text=True,
                              cwd=str(self.dir_path), timeout=10)
        self.assertEqual(run.stdout.strip(), "42")
        # Method body local was renamed
        self.assertNotIn("triple", obf)
        self.assertNotIn("int result", obf)

    # ── Virtualization (new) ──

    def test_virtualize_factorial(self):
        src = """
def factorial(n):
    if n == 0:
        return 1
    return n * factorial(n - 1)

print(factorial(7))
"""
        cfg = ObfConfig()
        cfg.virtualize = True
        cfg.mangle_names = False  # isolate virtualization
        cfg.encode_strings = False
        cfg.encode_integers = False
        cfg.strip_docstrings = False
        cfg.strip_comments = False
        out = obfuscate(src, "python", cfg)
        self.assertIn("_vm_", out)
        self.assertIn("_BC_", out)
        fp = self.dir_path / "v.py"
        fp.write_text(out)
        r = subprocess.run(["python3", str(fp)], capture_output=True, text=True, timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "5040")

    def test_virtualize_fibonacci_loop(self):
        src = """
def fib(n):
    a = 0
    b = 1
    i = 0
    while i < n:
        t = a + b
        a = b
        b = t
        i = i + 1
    return a

print(fib(10))
"""
        cfg = ObfConfig()
        cfg.virtualize = True
        out = obfuscate(src, "python", cfg)
        fp = self.dir_path / "v.py"
        fp.write_text(out)
        r = subprocess.run(["python3", str(fp)], capture_output=True, text=True, timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "55")

    def test_virtualize_leaves_unsupported_functions_alone(self):
        src = """
class Foo:
    def __init__(self):
        self.x = 10
    def get(self):
        return self.x

def add(a, b):
    return a + b

print(Foo().get() + add(1, 2))
"""
        cfg = ObfConfig()
        cfg.virtualize = True
        cfg.mangle_names = False
        out = obfuscate(src, "python", cfg)
        # add() is virtualizable, Foo's methods are not (class context)
        self.assertIn("_vm_", out)
        # Foo class still exists in source form
        self.assertIn("class Foo", out)
        fp = self.dir_path / "v.py"
        fp.write_text(out)
        r = subprocess.run(["python3", str(fp)], capture_output=True, text=True, timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "13")

    # ── Polymorphism + Metrics (new) ──

    def test_polymorphism_two_runs_differ(self):
        src = """
def f(n):
    if n == 0: return 1
    return n * f(n - 1)
print(f(5))
"""
        out1 = obfuscate(src, "python", ObfConfig.from_preset("paranoid"))
        out2 = obfuscate(src, "python", ObfConfig.from_preset("paranoid"))
        self.assertNotEqual(out1, out2,
                            "polymorphism: two unseeded runs produced identical output")

    def test_polymorphism_vm_opcode_permutation(self):
        import random
        vm_a = PythonVM(random.Random(1))
        vm_b = PythonVM(random.Random(2))
        # Different seeds should yield different opcode permutations
        self.assertNotEqual(vm_a.op, vm_b.op)
        # But both must cover the full op set
        self.assertEqual(set(vm_a.op.keys()), set(vm_b.op.keys()))

    def test_metrics_show_growth(self):
        src = """
def greet(person, greeting):
    message = greeting + " " + person
    return message

def main():
    user = "world"
    print(greet(user, "hello"))

main()
"""
        out = obfuscate(src, "python", ObfConfig.from_preset("heavy"))
        m = Metrics.compute(src, out)
        self.assertGreater(m["bytes"][1], m["bytes"][0])
        self.assertGreater(m["obfuscation_score"], 30)
        # User-defined identifiers (greet, person, greeting, message, main, user)
        # should be largely mangled away; built-ins (print) remain.
        self.assertGreater(m["identifier_transform_rate"], 0.5)
        s = Metrics.format(m)
        self.assertIn("obfuscation score", s)

    def test_verify_equivalence_python(self):
        src = """
def f(n): return n * n + 1
print(f(7))
"""
        out = obfuscate(src, "python", ObfConfig.from_preset("heavy"))
        passed, msg = verify_equivalence(src, out, "python")
        self.assertTrue(passed, msg)

    # ── VM for-range support (new) ──

    def test_virtualize_for_range(self):
        src = """
def s1(n):
    t = 0
    for i in range(n):
        t = t + i
    return t

def s2(a, b):
    t = 0
    for i in range(a, b):
        t = t + i
    return t

def s3(n):
    t = 0
    for i in range(n, 0, -1):
        t = t + i
    return t

print(s1(10))
print(s2(5, 10))
print(s3(5))
"""
        cfg = ObfConfig()
        cfg.virtualize = True
        out = obfuscate(src, "python", cfg)
        self.assertIn("_vm_", out)
        fp = self.dir_path / "f.py"
        fp.write_text(out)
        r = subprocess.run(["python3", str(fp)], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "45\n35\n15")

    # ── C anti-debug (new) ──

    @unittest.skipUnless(_have("gcc") and _have("strace"), "gcc or strace not available")
    def test_c_anti_debug_traps_strace(self):
        src = """
#include <stdio.h>

int main(void) {
    printf("alive\\n");
    return 0;
}
"""
        cfg = ObfConfig()
        cfg.anti_debug = True
        cfg.mangle_names = False  # isolate anti-debug from other transforms
        cfg.strip_comments = False
        obf = obfuscate(src, "c", cfg)
        self.assertIn("ptrace", obf)
        cfile = self.dir_path / "ad.c"
        cfile.write_text(obf)
        binp = self.dir_path / "ad"
        build = subprocess.run(["gcc", "-o", str(binp), str(cfile)],
                                capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, f"gcc: {build.stderr}\n{obf}")
        # Normal run: should print "alive"
        normal = subprocess.run([str(binp)], capture_output=True, text=True, timeout=5)
        self.assertEqual(normal.returncode, 0)
        self.assertIn("alive", normal.stdout)
        # Under strace: ptrace check fires, process exits nonzero, no output
        traced = subprocess.run(
            ["strace", "-o", "/dev/null", str(binp)],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(traced.returncode, 0,
                            "anti-debug did not trap under strace")

    # ── --metrics-json (new) ──

    def test_metrics_json_schema(self):
        import json as _json
        src = """
def add(a, b):
    return a + b
print(add(1, 2))
"""
        srcfile = self.dir_path / "s.py"
        srcfile.write_text(src)
        outfile = self.dir_path / "s.obf.py"
        proc = subprocess.run([
            "python3", "snailobfuscator.py",
            "-i", str(srcfile), "-o", str(outfile),
            "--preset", "heavy", "--metrics-json",
        ], capture_output=True, text=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # Output should be exactly one JSON object on stdout, nothing else
        line = proc.stdout.strip()
        self.assertTrue(line.startswith("{") and line.endswith("}"),
                        f"non-JSON output: {line!r}")
        m = _json.loads(line)
        for key in (
            "lines", "bytes", "size_ratio", "entropy", "entropy_delta",
            "unique_identifiers", "avg_identifier_length",
            "identifier_transform_rate", "obfuscation_score",
            "input", "output", "lang", "elapsed_ms",
        ):
            self.assertIn(key, m, f"missing key {key}")
        self.assertEqual(m["lang"], "python")
        self.assertGreater(m["obfuscation_score"], 0)


if __name__ == "__main__":
    unittest.main()
