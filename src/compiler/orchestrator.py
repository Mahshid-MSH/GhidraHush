import os
import re
import shutil
from pathlib import Path

from database.symbol_db import SymbolDB
from compiler.compilation_order import compilation_order
from compiler.compiler_service import CompilerService
from utils.ast_patcher import (
    analyze_ast_types,
    clean_decompiled_code,
    proactive_header_patch,
)
from llm.code_utils import pre_process_ghidra_types, extract_prototype

DIM, RED, GREEN, YELLOW, CYAN, RESET = (
    '\033[2m', '\033[91m', '\033[92m', '\033[93m', '\033[96m', '\033[0m')


def say(label, text, color=DIM, max_lines=14):
    """Print colored, optionally truncated diagnostic text."""
    lines = text.strip().splitlines()
    print(f"{color}{label}{RESET}")
    for line in lines[:max_lines]:
        print(f"{color}  | {line}{RESET}")
    if len(lines) > max_lines:
        print(f"{color}  | ... ({len(lines)} total lines){RESET}")

class CompilerOrchestrator:
    def __init__(
        self,
        workspace_dir=".",
        binary_name="",
    ):
        self.workspace = os.path.abspath(workspace_dir)
        self.compiler = CompilerService(self.workspace)
        self.dir_success = os.path.join(self.workspace, "compiled_successfully")
        self.dir_failed = os.path.join(self.workspace, "failed_functions")
        self.dir_output = os.path.join(self.workspace, "output_objects")
        self.header_path = os.path.join(self.workspace, "data_globals.h")
        self.stats = {"success": 0, "failed": 0}
        self._binary_name = binary_name or os.path.basename(os.environ.get("INPUT_EXE_PATH", ""))
        self.per_function = []

    # ------------------------------------------------------------------

    def _preflight_header(self, want_cpp=False):
        """Check the shared header and globals source before compiling functions."""
        def _check(name, text, label):
            probe = os.path.join(self.workspace, name)
            with open(probe, "w", encoding="utf-8") as f:
                f.write(text)
            try:
                ok, errors = self.compiler.compile(probe, self.dir_output)
            finally:
                try: os.unlink(probe)
                except OSError: pass
            if not ok:
                raise RuntimeError(
                    f"P0 preflight FAILED ({label}) -- fix the generator "
                    f"(symbol_db/dump_global_values) first.\n" + errors[:3000])

        _check("__hdr_probe__.c", "int __gh_probe__(void);\n", "data_globals.h as C")
        if want_cpp:
            _check(
                "__hdr_probe__.cpp",
                'extern "C" int __gh_probe__(void);\n',
                "data_globals.h as C++",
            )
        src = os.path.join(self.workspace, "data_globals.c")
        if os.path.isfile(src):
            ok, errors = self.compiler.compile(src, self.dir_output)
            if not ok:
                raise RuntimeError("P0 preflight FAILED (data_globals.c does not "
                                   "compile)\n" + errors[:3000])

    def process_directory(self, target_dir):
        for directory in (
            self.dir_success, self.dir_output, self.dir_failed
        ):
            os.makedirs(directory, exist_ok=True)
        for filename in ("data_globals.h", "data_globals.c"):
            src_path = os.path.join(self.workspace, filename)
            dst_path = os.path.join(target_dir, filename)
            if os.path.isfile(src_path):
                shutil.copy2(src_path, dst_path)
        files = [os.path.join(target_dir, f) for f in os.listdir(target_dir)
                 if f.endswith((".c", ".cpp"))
                 and f != "data_globals.c"]
        self._preflight_header(want_cpp=any(f.endswith(".cpp") for f in files))
        if not files:
            print(f"No .c/.cpp files found in {target_dir}")
            return

        ordered = compilation_order(target_dir, files)

        for filepath in ordered:
            self._process_one(filepath)

        print(f"\n{CYAN}{'=' * 60}{RESET}")
        print("Compile stage summary:")
        print(f"  {GREEN}compiled:  {self.stats['success']}{RESET}")
        print(f"  {RED}failed:    {self.stats['failed']}{RESET}")
        print(
            "  artifacts: compiled_successfully/ failed_functions/ "
            "output_objects/"
        )
        print(f"{CYAN}{'=' * 60}{RESET}")

        summary_payload = {
            "binary": self._binary_name,
            "totals": dict(self.stats),
            "success": self.stats['success'],
            "failed": self.stats['failed'],
            "functions": self.per_function,
        }

        # Safely attempt to write to the repository-level Excel report.
        try:
            from Auxiliary.compilation_report import CompilationReport
            project_root = Path(__file__).resolve().parents[2]
            report_path = project_root / "Results" / "comparisons.xlsx"

            rep = CompilationReport(str(report_path), sheet_name="Compilation Stats")
            rep.add_compilation_stats([summary_payload])
            print(
                "[xlsx] Compilation stats saved to sheet 'Compilation Stats' "
                f"in {report_path.name}"
            )
        except Exception as e:
            print(f"[xlsx warning] Skipping Excel reporting (openpyxl missing or error: {e})")
    # ------------------------------------------------------------------
    def _process_one(self, filepath):
        """Compile once, re-running only after resolving Ghidra symbols."""
        filename = os.path.basename(filepath)
        is_cpp = filename.endswith(".cpp")
        print(f"\n{'-' * 50}\nProcessing: {filename}")
        self._preprocess(filepath, is_cpp)
        resolved_already = set()
        while True:
            ok, errors = self.compiler.compile(filepath, self.dir_output)
            if ok:
                print(f"Success! {filename} compiled cleanly.")
                self._sync_prototype(filepath)
                shutil.move(filepath, os.path.join(self.dir_success, filename))
                self.stats["success"] += 1
                self.per_function.append({
                    "name": filename,
                    "ok": True,
                    "lang": ".cpp" if is_cpp else ".c",
                })
                return

            # Resolve known Ghidra symbols from binary data before recompiling.
            prog_missing = set(re.findall(
                r"[‘'\"]((?:DAT_|FUN_)[0-9A-Fa-f]+)[’'\"]", errors))
            prog_missing |= {n for n in re.findall(
                r"[‘'\"](_[A-Za-z]\w*)[’'\"] was not declared", errors)
                if n[1:] in SymbolDB(self.workspace).list_global_names()}
            prog_missing -= resolved_already          # loop guard
            if prog_missing:
                resolved_already |= prog_missing
                print(f"{YELLOW}[resolve] resolving {sorted(prog_missing)} "
                      f"inline{RESET}")
                from utils.add_missing_globals import add_missing_values
                add_missing_values(workspace_dir=self.workspace,
                                   path_to_binary=self._binary_name,
                                   names=sorted(prog_missing))
                continue
            break

        err_lines = [line for line in errors.splitlines() if "error:" in line]
        if any("data_globals.h" in line for line in err_lines):
            print(f"{RED}Errors in data_globals.h; the function is not at fault.{RESET}")
            self._retire_failed(filepath, errors, filename)
            raise RuntimeError("header blocked compilation -- fix the "
                               "generator, then re-run the stage")

        print(f"{YELLOW}Compilation failed: "
              f"{errors.count('error:')} error(s){RESET}")
        say("compiler stderr:", errors, RED, max_lines=12)
        self.per_function.append({
            "name": filename,
            "ok": False,
            "lang": ".cpp" if is_cpp else ".c",
        })
        self._retire_failed(filepath, errors, filename)
    # ------------------------------------------------------------------
    def _preprocess(self, filepath, is_cpp):
        """C: pycparser AST clean + proactive return-type patching.
        C++: regex preprocessing only (pycparser cannot parse std::)."""
        try:
            with open(filepath, encoding="utf-8", errors="ignore") as f:
                code = f.read()
            if is_cpp:
                cleaned = pre_process_ghidra_types(code)
            else:
                cleaned = clean_decompiled_code(code, header_path=self.header_path)
                ast_calls = analyze_ast_types(cleaned, header_path=self.header_path)
                if proactive_header_patch(self.header_path, ast_calls,
                                          workspace_dir=self.workspace):
                    self.compiler.compile_globals()
            cleaned = self._deterministic_normalize(cleaned)   # <-- NEW
            if cleaned != code:
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(cleaned)
                print(f"[preprocess] cleaned {os.path.basename(filepath)}")
        except Exception as e:
            print(f"[preprocess] skipped for {filepath}: {e}")

    # ------------------------------------------------------------------
    def _deterministic_normalize(self, code):
        """Fixes that never need an LLM:
        - builtin_strncpy -> strncpy (Ghidra emits __builtin_X; earlier LLM
          passes wrote builtin_X into processed files)
        - &ArrayGlobal -> ArrayGlobal (numerically identical address; kills
          the uint8_t(*)[N] -> char* error class entirely)"""
        code = re.sub(r'\b_{0,2}builtin_', '', code)
        for name in SymbolDB(self.workspace).array_global_names():
            # (?<![&\w]) keeps `a && arr` intact; (?!\s*\[) keeps `&arr[i]` (a pointer to
            # element i) from being turned into `arr[i]` (the element's VALUE).
            code = re.sub(rf'(?<![&\w])&{re.escape(name)}\b(?!\s*\[)', name, code)
        return code

    # ------------------------------------------------------------------
    def _sync_prototype(self, filepath):
        """Prototype of a file that COMPILED is ground truth -- record it."""
        with open(filepath, encoding="utf-8") as f:
            proto = extract_prototype(f.read())
        if not proto:
            return
        db = SymbolDB(self.workspace)
        if db.parse_and_upsert_prototype(proto):
            db.export_header(os.path.basename(self.header_path))
            print(f"[sync] {proto}")

    # ------------------------------------------------------------------
    def _retire_failed(self, filepath, errors, filename):
        stem, _ = os.path.splitext(filename)
        print(f"!!!! Failed to compile {filename} !!!!")
        with open(os.path.join(self.dir_failed, stem + ".err"),
                  "w", encoding="utf-8") as f:
            f.write(errors)
        shutil.move(filepath, os.path.join(self.dir_failed, filename))
        self.stats["failed"] += 1