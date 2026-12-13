#!/usr/bin/env python3
import hashlib
import os
import re
import subprocess
import tempfile

_ERROR_LINE_RE_TPL = r"^{path}:(\d+):\d+:\s*(?:fatal )?error:"


class ProbeError(RuntimeError):
    """The oracle itself is broken (not 'the type is absent')."""


def _compiler_id(compiler, extra_flags, preamble=()):

    try:
        out = subprocess.run([compiler, "--version"], capture_output=True,
                             text=True, timeout=60).stdout
        ver = out.strip().splitlines()[0] if out.strip() else "unknown"
    except Exception:
        ver = "unknown"
    pre = hashlib.sha1("\n".join(preamble).encode()).hexdigest()[:8]
    return hashlib.sha1(
        f"{compiler}|{ver}|{extra_flags}|{pre}".encode()).hexdigest()[:16]


def _first_probe_line(preamble):
    """1-based line number of the first candidate line in the probe source."""
    return sum(p.count("\n") + 1 for p in preamble) + 2


def build_probe_source(preamble, candidates):

    lines = list(preamble)
    lines.append("static void __type_probe_all(void) {")
    for i, (name, kind) in enumerate(candidates):
        qualified = f"{kind} {name}" if kind in ("struct", "union", "enum") else name
        lines.append(f"    {{ {qualified} __probe_var_{i}; (void)__probe_var_{i}; }}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _probe_flags(compiler, extra_flags):
    flags = list(extra_flags or [])
    if "clang" in os.path.basename(compiler).lower():
        flags.append("-ferror-limit=0")      # clang default is 20
    else:
        flags.append("-fmax-errors=0")       # gcc: 0 == unlimited
    return flags


def _compile_probe(src, compiler, extra_flags, timeout=300):
    """
    Writes the C code to disk, runs a syntax check, and captures the errors.

    Why it's here: This is the execution engine. It safely runs the "oracle" query
    against the compiler using the `-fsyntax-only` flag (checking for errors without
    building an executable). It also handles writing and deleting the temporary
    C files so your file system isn't cluttered with dummy files.

    Returns (stderr, path, returncode).
    """
    with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False,
                                     encoding="utf-8") as f:
        f.write(src)
        path = f.name
    try:
        proc = subprocess.run(
            [compiler, "-fsyntax-only", *_probe_flags(compiler, extra_flags), path],
            capture_output=True, text=True, timeout=timeout)
        return proc.stderr or "", path, proc.returncode
    finally:
        os.unlink(path)


def _error_lines(stderr, path):
    pat = re.compile(_ERROR_LINE_RE_TPL.format(path=re.escape(path)), re.MULTILINE)
    return {int(m.group(1)) for m in pat.finditer(stderr)}


def _checked_error_lines(stderr, path, rc, first_probe_line, what):
    """Error lines of the probe body; raises ProbeError if the oracle is unsound."""
    err_lines = _error_lines(stderr, path)
    bad_preamble = sorted(l for l in err_lines if l < first_probe_line)
    if bad_preamble:
        head = "\n".join(stderr.splitlines()[:5])
        raise ProbeError(f"{what}: preamble does not compile "
                         f"(line(s) {bad_preamble[:5]}):\n{head}")
    if rc != 0 and not err_lines:
        head = "\n".join(stderr.splitlines()[:5])
        raise ProbeError(f"{what}: compiler exited with status {rc} but no "
                         f"error line could be attributed to the probe file:\n{head}")
    return err_lines


def probe_type_names(candidates, compiler, preamble, extra_flags=None,
                     cache_get=None, cache_set=None):

    cid = _compiler_id(compiler, extra_flags, preamble)
    keys = {c: f"{cid}|{c[1]}|{c[0]}" for c in candidates}

    results, pending = {}, list(candidates)
    if cache_get is not None:
        cached = cache_get([keys[c] for c in pending])
        pending = [c for c in pending if keys[c] not in cached]
        for c in candidates:
            if keys[c] in cached:
                results[c] = cached[keys[c]]

    if pending:
        # Pass 1: which names does the SDK already provide?
        stderr, path, rc = _compile_probe(build_probe_source(preamble, pending),
                                          compiler, extra_flags)
        start = _first_probe_line(preamble)
        err_lines = _checked_error_lines(stderr, path, rc, start, "pass 1")
        missing = []
        for i, cand in enumerate(pending):
            if (start + i) in err_lines:
                missing.append(cand)
            else:
                results[cand] = "sdk"

        # Pass 2: absent vs macro (only for the missing minority)
        if missing:
            preamble2 = list(preamble) + [f"#undef {n}" for n, _ in missing] + [""]
            stderr2, path2, rc2 = _compile_probe(
                build_probe_source(preamble2, missing), compiler, extra_flags)
            start2 = _first_probe_line(preamble2)
            err2 = _checked_error_lines(stderr2, path2, rc2, start2, "pass 2")
            for j, cand in enumerate(missing):
                results[cand] = "absent" if (start2 + j) in err2 else "macro"

        if cache_set is not None:
            cache_set({keys[c]: results[c] for c in pending})

    return results