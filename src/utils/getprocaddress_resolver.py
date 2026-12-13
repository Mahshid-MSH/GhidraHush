#!/usr/bin/env python3
"""Resolve GetProcAddress results and propagate recovered Ghidra function types.

Changes versus the previous version
-----------------------------------
* The API-name argument is traced through the *whole* SSA def-chain
  (COPY / CAST / INDIRECT / MULTIEQUAL / PTRSUB / INT_ADD).  Compilers hoist
  the name pointer above the nested GetModuleHandle/LoadLibrary call, so the
  decompiler wraps it in an INDIRECT; the old code only accepted a direct
  COPY/PTRSUB and therefore failed on every real call site.
* A listing-level fallback (PUSH/MOV/LEA immediates before the call) is used
  when the P-code chain cannot be resolved.  It only accepts a string that
  matches a known API, so it can never type a call site with a wrong name.
* GetProcAddress call sites are found through thunks too, and the thunk body
  itself (a bare JMP) is no longer treated as a call site.
* Function definitions are indexed from the program's data type manager AND
  from Ghidra's bundled Windows archive (windows_vs12_32.gdt), which is only
  *referenced* by the program, never merged into it.  Matches are resolved
  into the program's data type manager before being applied.
* The recovered type is applied to the destination that actually matters:
  a global (``g_pFn = GetProcAddress(...)``) gets its data type set, a local
  gets its decompiler symbol retyped.
"""

import os
import re

from ghidra.framework import Application
from ghidra.program.model.data import (
    DataTypeConflictHandler,
    DataUtilities,
    FileDataTypeManager,
    FunctionDefinition,
    Pointer,
    TypeDef,
)
from ghidra.program.model.pcode import HighFunctionDBUtil, PcodeOp
from ghidra.program.model.symbol import SourceType
from java.io import File

# Bundled Ghidra archives that contain Win32 FunctionDefinitions.
# (module name, path relative to the module's data directory)
BUNDLED_ARCHIVES = (
    ("Base", "typeinfo/win32/windows_vs12_32.gdt"),
)

_API_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
_MODULE_SUFFIXES = (".dll", ".exe", ".drv", ".sys", ".ocx")
_PASSTHROUGH_OPS = (PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INDIRECT)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _norm(name):
    """Lowercase, strip leading underscores and a stdcall '@N' suffix."""
    return name.lower().lstrip("_").split("@")[0]


def is_gpa_function(func):
    """True if func is GetProcAddress or a thunk (chain) to it."""
    hops = 0
    while func is not None and hops < 4:
        if _norm(func.getName()) == "getprocaddress":
            return True
        func = func.getThunkedFunction(False) if func.isThunk() else None
        hops += 1
    return False


def trace_to_const(vn, depth=0):
    """Follow the SSA def-chain of a varnode to a constant offset, or None."""
    if vn is None or depth > 12:
        return None
    if vn.isConstant():
        return vn.getOffset()

    d = vn.getDef()
    if d is None:
        return None
    opc = d.getOpcode()

    if opc in _PASSTHROUGH_OPS:
        # INDIRECT: input 0 is the value before the (call) side effect.
        return trace_to_const(d.getInput(0), depth + 1)

    if opc == PcodeOp.MULTIEQUAL:
        vals = {
            trace_to_const(d.getInput(i), depth + 1)
            for i in range(d.getNumInputs())
        }
        if len(vals) == 1 and None not in vals:
            return vals.pop()
        return None

    if opc == PcodeOp.PTRSUB:
        base, off = d.getInput(0), d.getInput(1)
        # Global address form: PTRSUB(const 0, const addr).
        if base.isConstant() and base.getOffset() == 0 and off.isConstant():
            return off.getOffset()
        return None  # stack-relative pointer: not a static string

    if opc == PcodeOp.INT_ADD:
        a, b = d.getInput(0), d.getInput(1)
        if b.isConstant():
            base = trace_to_const(a, depth + 1)
            return None if base is None else base + b.getOffset()
        return None

    return None


def read_cstring(program, addr, limit=255):
    """Read a plausible API name (identifier characters only) or None."""
    mem = program.getMemory()
    if addr is None or not mem.contains(addr):
        return None
    out = bytearray()
    try:
        for i in range(limit):
            b = mem.getByte(addr.add(i)) & 0xFF
            if b == 0:
                break
            out.append(b)
        else:
            return None  # no terminator within limit
    except Exception:
        return None
    text = out.decode("ascii", errors="ignore").strip()
    return text if _API_NAME_RE.fullmatch(text) else None


def dump_chain(vn, max_depth=8):
    """Debug helper: print the def-chain of a varnode."""
    depth = 0
    while vn is not None and depth < max_depth:
        d = vn.getDef()
        print(f"{'   ' * depth}         {vn} <= {d}")
        if d is None:
            break
        vn = d.getInput(0)
        depth += 1


# ---------------------------------------------------------------------------
# Type index
# ---------------------------------------------------------------------------
def _index_manager(dtm, apis, typedefs):
    """Index FunctionDefinitions and TypeDefs; earlier sources take priority."""
    it = dtm.getAllDataTypes()
    while it.hasNext():
        dt = it.next()
        key = dt.getName().lower()
        if isinstance(dt, FunctionDefinition):
            apis.setdefault(key, dt)
        elif isinstance(dt, TypeDef):
            typedefs.setdefault(key, dt)


def build_type_index(program, extra_gdt_paths=None):
    """Return (apis, typedefs, open_archives). Caller closes open_archives.

    Explicit custom GDT archives are indexed first, then the active program DTM,
    then Ghidra's bundled Windows definitions. This priority ensures a type
    supplied by the user's header is not shadowed by a conflicting PDB/default
    type with the same name.
    """
    apis, typedefs, opened = {}, {}, []

    custom_paths = []
    seen_paths = set()
    for path in extra_gdt_paths or []:
        absolute = os.path.abspath(str(path))
        normalized = os.path.normcase(absolute)
        if normalized not in seen_paths:
            custom_paths.append(absolute)
            seen_paths.add(normalized)

    for path in custom_paths:
        if not os.path.isfile(path):
            print(f"     [warn] custom GDT does not exist: {path}")
            continue
        mgr = None
        try:
            mgr = FileDataTypeManager.openFileArchive(File(path), False)
            opened.append(mgr)
            _index_manager(mgr, apis, typedefs)
            print(f"     Indexed custom type archive: {path}")
        except Exception as e:
            if mgr is not None:
                try:
                    mgr.close()
                except Exception:
                    pass
            print(f"     [warn] could not index custom archive {path}: {e}")

    # The program DTM contains PDB types and copies already imported by the
    # extractor. It is deliberately secondary to explicit custom archives.
    _index_manager(program.getDataTypeManager(), apis, typedefs)

    for module, rel in BUNDLED_ARCHIVES:
        mgr = None
        try:
            rf = Application.getModuleDataFile(module, rel)
            bundled_path = str(rf.getFile(False).getAbsolutePath())
            normalized = os.path.normcase(os.path.abspath(bundled_path))
            if normalized in seen_paths:
                continue
            mgr = FileDataTypeManager.openFileArchive(File(bundled_path), False)
            opened.append(mgr)
            _index_manager(mgr, apis, typedefs)
            print(f"     Indexed bundled type archive: {bundled_path}")
        except Exception as e:
            if mgr is not None:
                try:
                    mgr.close()
                except Exception:
                    pass
            print(f"     [warn] bundled archive {module}/{rel} not available: {e}")

    print(
        f"     Type index: {len(apis)} function definitions, "
        f"{len(typedefs)} typedefs."
    )
    return apis, typedefs, opened


def _canonical_typedef_name(type_name):
    """Normalize common function-pointer typedef naming conventions.

    Examples:
      PFN_NtQueryInformationProcess -> ntqueryinformationprocess
      LPFN_NtQueryInformationProcess -> ntqueryinformationprocess
      NtQueryInformationProcess_t -> ntqueryinformationprocess
      NtQueryInformationProcessPtr -> ntqueryinformationprocess

    Only known pointer/function typedef affixes are removed. A candidate is
    still accepted only when its canonical name exactly matches the requested
    API (optionally with an A/W suffix).
    """
    name = re.sub(r"[^a-zA-Z0-9_]", "", str(type_name)).lower().strip("_")

    prefixes = (
        "lpfn_", "pfn_", "funcptr_", "fnptr_", "functionptr_",
        "lpfn", "pfn", "funcptr", "fnptr", "functionptr",
    )
    for prefix in prefixes:
        if name.startswith(prefix):
            name = name[len(prefix):]
            break

    # Generic P/LP prefixes are handled only as a single leading marker.
    # Exact canonical comparison below prevents unrelated types matching.
    if name.startswith("lp"):
        name = name[2:]
    elif name.startswith("p"):
        name = name[1:]

    suffixes = (
        "_function_pointer", "_function_ptr", "_function", "_funcptr",
        "_fnptr", "_func", "_fn", "_ptr", "_t",
        "functionpointer", "functionptr", "funcptr", "fnptr", "pointer", "ptr",
    )
    for suffix in suffixes:
        if name.endswith(suffix):
            name = name[:-len(suffix)]
            break

    return name.strip("_")


def lookup_type(api_name, apis, typedefs):
    """Find a function definition or function-pointer typedef for an API."""
    low = _norm(api_name)
    api_variants = {low, low + "a", low + "w"}

    for candidate in (low, low + "a", low + "w"):
        fd = apis.get(candidate)
        if fd is not None:
            return fd, "function"

    # Prefer conventional exact names first.
    direct_names = (low, "lp" + low, "p" + low)
    for candidate in direct_names:
        td = typedefs.get(candidate)
        if td is not None:
            return td, "typedef"

    # Then support common PFN_/LPFN_/suffix naming styles. Requiring an exact
    # canonical API-name match avoids guessing based on partial substrings.
    matches = []
    for key, td in typedefs.items():
        if _canonical_typedef_name(key) in api_variants:
            matches.append((key, td))

    if matches:
        # Dict insertion order reflects source priority: custom GDTs were
        # indexed before the program DTM and bundled definitions.
        matched_name, matched_type = matches[0]
        if matched_name != low:
            print(
                f"         Matched typedef alias '{matched_name}' "
                f"for API '{api_name}'."
            )
        if len(matches) > 1:
            print(
                f"         [warn] {len(matches)} typedef aliases match "
                f"'{api_name}'; using '{matched_name}'."
            )
        return matched_type, "typedef"

    return None, None


def to_program_pointer_type(program, dt, kind):
    """Import the matched type and ensure the result is a function pointer."""
    dtm = program.getDataTypeManager()
    resolved = dtm.resolve(dt, DataTypeConflictHandler.DEFAULT_HANDLER)

    if kind == "function":
        return dtm.getPointer(resolved)

    # Unwrap typedef layers to distinguish a function-pointer typedef from a
    # typedef of a bare function signature.
    base = resolved
    depth = 0
    while isinstance(base, TypeDef) and depth < 32:
        base = base.getBaseDataType()
        depth += 1

    if isinstance(base, Pointer) and isinstance(base.getDataType(), FunctionDefinition):
        return resolved
    if isinstance(base, FunctionDefinition):
        return dtm.getPointer(resolved)

    raise TypeError(
        f"Matched typedef '{dt.getName()}' is not a function pointer "
        f"(underlying type: {base.getName()}). Check the header declaration."
    )


# ---------------------------------------------------------------------------
# Call-site discovery
# ---------------------------------------------------------------------------
def collect_gpa_call_sites(program):
    """Return the set of instruction addresses that reference GetProcAddress."""
    fm = program.getFunctionManager()
    symtab = program.getSymbolTable()
    ref_mgr = program.getReferenceManager()

    targets = set()
    for f in fm.getFunctions(True):          # internal functions and thunks
        if is_gpa_function(f):
            targets.add(f.getEntryPoint())
    for f in fm.getExternalFunctions():
        if _norm(f.getName()) == "getprocaddress":
            targets.add(f.getEntryPoint())
    for s in symtab.getSymbols("GetProcAddress"):
        if s.getAddress():
            targets.add(s.getAddress())
        if s.isExternal():
            loc = program.getExternalManager().getExternalLocation(s)
            if loc and loc.getAddress():
                targets.add(loc.getAddress())

    sites = set()
    for addr in targets:
        for ref in ref_mgr.getReferencesTo(addr):
            frm = ref.getFromAddress()
            if not frm.isMemoryAddress():
                continue
            holder = fm.getFunctionContaining(frm)
            if holder is not None and holder.isThunk():
                continue                     # the import thunk's own JMP
            sites.add(frm)
    return sites


def op_calls_gpa(program, op, call_sites):
    """Decide whether a P-code CALL/CALLIND is a GetProcAddress call."""
    if op.getSeqnum().getTarget() in call_sites:
        return True
    in0 = op.getInput(0)
    if in0 is not None and in0.isAddress():
        callee = program.getFunctionManager().getFunctionAt(in0.getAddress())
        if callee is not None and is_gpa_function(callee):
            return True
    return False


# ---------------------------------------------------------------------------
# API-name recovery
# ---------------------------------------------------------------------------
def name_from_pcode(program, op):
    """Recover the lpProcName string through the SSA def-chain."""
    off = trace_to_const(op.getInput(2))
    if off is None:
        return None
    space = program.getAddressFactory().getDefaultAddressSpace()
    return read_cstring(program, space.getAddress(off))


def name_candidates_from_listing(program, call_addr, max_back=40):
    """Identifier-like strings loaded by instructions just before the call.

    Nearest first.  DLL names are dropped.  With nested calls such as
    GetProcAddress(GetModuleHandle("kernel32.dll"), "Name") the API name is
    NOT the second PUSH before the call, so we collect every candidate and let
    the caller validate against known API names.
    """
    fm = program.getFunctionManager()
    listing = program.getListing()
    space = program.getAddressFactory().getDefaultAddressSpace()
    func = fm.getFunctionContaining(call_addr)
    entry = func.getEntryPoint() if func else None

    cands = []
    ins = listing.getInstructionBefore(call_addr)
    steps = 0
    while ins is not None and steps < max_back:
        if entry is not None and ins.getAddress().compareTo(entry) < 0:
            break
        if ins.getFlowType().isTerminal():
            break
        if ins.getMnemonicString().upper() in ("PUSH", "MOV", "LEA"):
            for i in range(ins.getNumOperands()):
                sc = ins.getScalar(i)
                if sc is None:
                    continue
                s = read_cstring(program, space.getAddress(sc.getUnsignedValue() & 0xFFFFFFFF))
                if s and not s.lower().endswith(_MODULE_SUFFIXES) and s not in cands:
                    cands.append(s)
        ins = ins.getPrevious()
        steps += 1
    return cands


# ---------------------------------------------------------------------------
# Applying the recovered type
# ---------------------------------------------------------------------------
def _already_function_pointer(data_type):
    """True if data_type is (a typedef of) a pointer to a function definition."""
    t = data_type
    while isinstance(t, TypeDef):
        t = t.getBaseDataType()
    return isinstance(t, Pointer) and isinstance(t.getDataType(), FunctionDefinition)


def retype_global(program, addr, fn_ptr_type):
    """Set the data type of a global that receives the GetProcAddress result."""
    listing = program.getListing()
    cur = listing.getDataAt(addr)
    if cur is not None and cur.getDataType() is not None:
        if _already_function_pointer(cur.getDataType()):
            return False  # keep what the PDB / earlier pass already provided
    try:
        DataUtilities.createData(
            program, addr, fn_ptr_type, -1, False,
            DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA,
        )
        return True
    except Exception:
        try:
            listing.clearCodeUnits(addr, addr.add(fn_ptr_type.getLength() - 1), False)
            listing.createData(addr, fn_ptr_type)
            return True
        except Exception as e:
            print(f"            Failed to type global at {addr}: {e}")
            return False


def find_destinations(out_vn):
    """Walk the uses of the call result.

    Returns (global_addrs, local_varnodes): memory addresses it is stored to
    and local varnodes (including the result itself) that carry it.
    """
    globals_, locals_, seen = [], [], set()
    stack = [out_vn]
    while stack:
        vn = stack.pop()
        key = str(vn)
        if key in seen:
            continue
        seen.add(key)

        addr = vn.getAddress()
        if addr is not None and addr.isMemoryAddress() and not vn.isConstant():
            globals_.append(addr)        # RAM-space varnode == a global
        else:
            locals_.append(vn)

        it = vn.getDescendants()
        while it.hasNext():
            d = it.next()
            opc = d.getOpcode()
            if opc in _PASSTHROUGH_OPS and d.getOutput() is not None:
                stack.append(d.getOutput())
            elif opc == PcodeOp.STORE and d.getInput(2) is vn:
                off = trace_to_const(d.getInput(1))
                if off is not None:
                    space = vn.getAddress().getAddressSpace()
                    globals_.append(
                        out_vn.getAddress().getAddressSpace().getAddress(0).getNewAddress(off)
                        if False else _default_space(vn).getAddress(off)
                    )
    return globals_, locals_


def _default_space(vn):
    return vn.getHigh().getHighFunction().getFunction().getProgram() \
        .getAddressFactory().getDefaultAddressSpace()


def apply_type(program, op, fn_ptr_type):
    """Apply the type to every destination of the call result; return count."""
    out = op.getOutput()
    if out is None:
        return 0

    applied = 0
    globals_, locals_ = find_destinations(out)

    for addr in globals_:
        if retype_global(program, addr, fn_ptr_type):
            print(f"            Typed global at {addr} as {fn_ptr_type.getName()}")
            applied += 1

    done = set()
    for vn in locals_:
        hv = vn.getHigh()
        sym = hv.getSymbol() if hv is not None else None
        if sym is None or sym.isGlobal() or sym.getName() in done:
            continue
        done.add(sym.getName())
        try:
            HighFunctionDBUtil.updateDBVariable(
                sym, None, fn_ptr_type, SourceType.USER_DEFINED
            )
            print(f"            Retyped local '{sym.getName()}' to {fn_ptr_type.getName()}")
            applied += 1
        except Exception as e:
            print(f"            Failed to retype '{sym.getName()}': {e}")
    return applied


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def resolve_getprocaddress_types(program, decompiler, extra_gdt_paths=None):
    """Match GetProcAddress names to indexed function types and apply them.

    ``extra_gdt_paths`` should contain the custom GDT archives generated from
    project-specific Windows/API headers. They are indexed directly, even if
    the program already existed before those archives were generated.
    """
    apis, typedefs, opened = build_type_index(program, extra_gdt_paths)

    call_sites = collect_gpa_call_sites(program)
    fm = program.getFunctionManager()

    target_funcs = set()
    for call_addr in call_sites:
        func = fm.getFunctionContaining(call_addr)
        if func:
            target_funcs.add(func)
    print(f" Spread across {len(target_funcs)} function(s).")

    stats = {"sites": 0, "named": 0, "typed": 0}
    tx_id = program.startTransaction("Propagate GetProcAddress Data Types via P-Code")
    try:
        for func in target_funcs:
            results = decompiler.decompileFunction(func, 60, None)
            high_func = results.getHighFunction()
            if not high_func:
                print(f"     Failed to decompile function {func.getName()}")
                continue

            ops = high_func.getPcodeOps()
            while ops.hasNext():
                op = ops.next()
                if op.getOpcode() not in (PcodeOp.CALL, PcodeOp.CALLIND):
                    continue
                if not op_calls_gpa(program, op, call_sites):
                    continue
                if op.getNumInputs() <= 2:
                    continue

                call_addr = op.getSeqnum().getTarget()
                stats["sites"] += 1
                print(f"     Matched GetProcAddress call at {call_addr} in function {func.getName()}")

                # 1) P-code def-chain
                api_name = name_from_pcode(program, op)
                source = "p-code"

                # 2) listing fallback, accepted only if it matches a known API
                if not api_name:
                    for cand in name_candidates_from_listing(program, call_addr):
                        if lookup_type(cand, apis, typedefs)[0] is not None:
                            api_name, source = cand, "listing"
                            break

                if not api_name:
                    print(f"         Could not extract valid API name for {call_addr}.")
                    dump_chain(op.getInput(2))
                    continue

                stats["named"] += 1
                print(f"        -> Resolved API string: '{api_name}' ({source})")

                dt, kind = lookup_type(api_name, apis, typedefs)
                if dt is None:
                    print(
                        f"        No matching TypeDef/FunctionDefinition found for "
                        f"'{api_name}'."
                    )
                    print(
                        "         Check that the custom GDT is passed to "
                        "resolve_getprocaddress_types() and that its typedef "
                        "is a function-pointer type."
                    )
                    continue

                try:
                    fn_ptr_type = to_program_pointer_type(program, dt, kind)
                except Exception as e:
                    print(f"        Could not import type for '{api_name}': {e}")
                    continue

                if apply_type(program, op, fn_ptr_type):
                    stats["typed"] += 1
    finally:
        program.endTransaction(tx_id, True)
        for mgr in opened:
            try:
                mgr.close()
            except Exception:
                pass

    print(
        f" GetProcAddress summary: {stats['sites']} call site(s), "
        f"{stats['named']} name(s) recovered, {stats['typed']} typed."
    )
    return target_funcs


def propagate_downstream_types(program, decompiler, target_funcs):
    """Propagate known call-argument types to undefined internal parameters."""
    print("\nStarting Forward Type Propagation to downstream functions...")
    tx_id = program.startTransaction("Propagate Types Downstream")

    try:
        for func in target_funcs:
            results = decompiler.decompileFunction(func, 60, None)
            high_func = results.getHighFunction()
            if not high_func:
                continue

            ops = high_func.getPcodeOps()
            while ops.hasNext():
                op = ops.next()
                if op.getOpcode() != PcodeOp.CALL:
                    continue

                target_addr = op.getInput(0).getAddress()
                target_func = program.getFunctionManager().getFunctionAt(target_addr)

                if not target_func or target_func.isExternal() or target_func.isThunk():
                    continue

                params = target_func.getParameters()

                for i in range(1, op.getNumInputs()):
                    param_idx = i - 1
                    if param_idx >= len(params):
                        break

                    arg_vn = op.getInput(i)
                    if not arg_vn or not arg_vn.getHigh():
                        continue

                    arg_dt = arg_vn.getHigh().getDataType()
                    if not arg_dt:
                        continue

                    arg_dt_name = arg_dt.getName().lower()

                    if "undefined" not in arg_dt_name and "int" not in arg_dt_name:
                        target_param = params[param_idx]
                        param_dt_name = target_param.getDataType().getName().lower()

                        if "undefined" in param_dt_name:
                            print(
                                f"    [>] Propagating type '{arg_dt.getName()}' "
                                f"to '{target_func.getName()}' "
                                f"(Parameter {param_idx + 1})"
                            )
                            try:
                                target_param.setDataType(arg_dt, SourceType.USER_DEFINED)
                            except Exception as e:
                                print(f"Failed to update parameter: {e}")

    finally:
        program.endTransaction(tx_id, True)
        print(" Propagation complete.")