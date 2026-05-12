import unittest
import subprocess
import os
import tempfile
from pathlib import Path

from snailobfuscator import obfuscate, ObfConfig, EXT_TO_LANG

class TestSnailObfuscator(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.dir_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def run_and_verify(self, source: str, lang: str, expected_output: str, cfg: ObfConfig):
        # Write original source
        ext = {"python": ".py", "javascript": ".js", "go": ".go"}[lang]
        orig_file = self.dir_path / f"orig{ext}"
        orig_file.write_text(source)

        # Obfuscate
        obf_source = obfuscate(source, lang, cfg)
        obf_file = self.dir_path / f"obf{ext}"
        obf_file.write_text(obf_source)

        # Run obfuscated file
        try:
            if lang == "python":
                cmd = ["python3", str(obf_file)]
            elif lang == "javascript":
                cmd = ["node", str(obf_file)]
            elif lang == "go":
                # Go requires a module if we use imports, or just run the single file
                cmd = ["go", "run", str(obf_file)]

            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.strip(), expected_output.strip(), f"Output mismatch for {lang} with {cfg}")
        except subprocess.CalledProcessError as e:
            self.fail(f"Execution failed for {lang} with {cfg}. Error: {e.stderr}\n\nCode:\n{obf_source}")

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
        # Exclude 'fortress' since it has a loop detection/anti-debug that might break in raw Node execution without browser context sometimes. Actually anti-debug is disabled in node context? Wait, the JS anti-debug traps `debugger` and uses `setInterval`, which keeps Node running forever!
        # So for JS, we should test presets without anti-debug, or at least be careful.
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

if __name__ == "__main__":
    unittest.main()
