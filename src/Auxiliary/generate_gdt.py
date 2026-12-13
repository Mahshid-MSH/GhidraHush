#!/usr/bin/env python3
import argparse
import os
from pathlib import Path

import pyghidra

# Start the JVM before importing Ghidra Java modules.
pyghidra.start("-Xmx4g")

import jpype
from java.io import File
from ghidra.program.model.data import FileDataTypeManager, DataTypeManager
from ghidra.app.util.cparser.C import CParserUtils
from ghidra.util.task import TaskMonitor

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "workspace" / "generated_gdt"


def create_win_stubs(output_dir: str) -> str:
    """Write a temporary header with common Windows types."""
    stubs_path = os.path.join(output_dir, "win_stubs.h")
    stubs_content = """
#ifndef WIN_STUBS_H
#define WIN_STUBS_H
#define interface struct
#define WINAPI_PARTITION_DESKTOP 1
#define WINAPI_FAMILY_PARTITION(x) 1
#define DECLSPEC_DEPRECATED

/* SAL annotations: remove them for Ghidra C parsing */
#define _In_
#define _In_opt_
#define _Out_
#define _Out_opt_
#define _Inout_
#define _Return_type_success_(expr)
#define _When_(condition, annotation)
#define _Out_range_(operator, value)
#define _In_reads_opt_(count)
#define _In_reads_bytes_(count)
#define _Out_writes_bytes_(count)
#define _Out_writes_bytes_opt_(count)
#define _Inout_updates_(count)
#define _Strict_type_match_

/* Windows declaration modifiers */
#define NTAPI
#define __kernel_entry
#define NTSYSCALLAPI
#define OPTIONAL
#define IN
#define OUT
#define CONST const

/* GUID and COM identifier types */

typedef struct _GUID {
    unsigned long Data1;
    unsigned short Data2;
    unsigned short Data3;
    unsigned char Data4[8];
} GUID;

typedef GUID IID;
typedef GUID CLSID;

typedef const IID *REFIID;
typedef const CLSID *REFCLSID;

typedef GUID *LPGUID;
typedef IID *LPIID;
typedef CLSID *LPCLSID;
typedef unsigned long ULONG;
typedef ULONG *PULONG;
typedef long LONG;
typedef LONG *PLONG;
typedef unsigned short USHORT;
typedef USHORT *PUSHORT;
typedef unsigned long DWORD;
typedef DWORD *PDWORD;
typedef DWORD *LPDWORD;
typedef unsigned long ULONG_PTR;
typedef int BOOL;
typedef void *HANDLE;
typedef void *PVOID;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef char *LPSTR;
typedef const char *LPCSTR;
typedef unsigned short WCHAR;
typedef WCHAR *PWSTR;
typedef unsigned short *LPWSTR;
typedef const unsigned short *LPCWSTR;
typedef long HRESULT;
typedef unsigned char BYTE;
typedef BYTE *PBYTE;
typedef unsigned short WORD;
typedef WORD *PWORD;
typedef int INT;
typedef unsigned int UINT;
typedef void VOID;
#define MAX_PATH 260
#define WINBASEAPI

typedef char CHAR;
typedef CHAR *PCHAR;
typedef unsigned long DWORD_PTR;
typedef unsigned long SIZE_T;
typedef void *HMODULE;
typedef void *HINSTANCE;
typedef wchar_t TCHAR;
#endif
"""
    with open(stubs_path, "w", encoding="utf-8") as f:
        f.write(stubs_content.strip())

    # MAPI.h does #include <winapifamily.h>; an empty file satisfies it.
    open(os.path.join(output_dir, "winapifamily.h"), "w").close()
    return stubs_path


def build_gdt(
    header_path: str,
    output_dir: str,
    compiler_args: list[str],
    verify_type: str = None,
) -> bool:
    os.makedirs(output_dir, exist_ok=True)
    base_name = os.path.basename(header_path)
    name_without_ext = os.path.splitext(base_name)[0]
    gdt_filename = f"{name_without_ext}.gdt"
    gdt_path = os.path.join(output_dir, gdt_filename)

    print(f"Initializing GDT Archive: {gdt_path}")
    gdt_file = File(gdt_path)

    if gdt_file.exists():
        print(f"Removing existing archive at {gdt_path}")
        gdt_file.delete()

    dt_mgr = FileDataTypeManager.createFileArchive(gdt_file)
    stubs_path = create_win_stubs(output_dir)
    open_dtmgrs = jpype.JArray(DataTypeManager)(0)
    filenames = jpype.JArray(jpype.JString)([stubs_path, header_path])

    # Remove Windows calling conventions and modifiers before parsing.
    flags = [
        "-D_WINDOWS",
        "-D_X86_",
        "-DFAR=",
        "-DNEAR=",
        "-DPASCAL=",
        "-DWINAPI=",
        "-DCALLBACK=",
        "-D_WIN32_WINNT=0x0601",
        "-DAPIENTRY=",
        "-D__far=",
        "-D__near=",
        "-D__cdecl=",
        "-D__stdcall=",
        "-D__pascal=",
        "-D__RPCNDR_H_VERSION__=600",
        "-D__fastcall=",
        "-DSTDMETHODCALLTYPE=",
        "-D__RPC_FAR=",
        "-DBEGIN_INTERFACE=",
        "-DEND_INTERFACE=",
        "-DCONST_VTBL=",
        "-DEXTERN_C=extern",
        "-D__RPCNDR_H_VERSION__=600",
        "-Dinterface=struct",
        f"-I{output_dir}",                  # finds the empty winapifamily.h
        f"-I{os.path.dirname(header_path)}",
    ]
    if compiler_args:
        flags.extend(compiler_args)

    parser_args = jpype.JArray(jpype.JString)(flags)

    ok = False
    try:
        print(f"Parsing stubs and {header_path}...")

        CParserUtils.parseHeaderFiles(
            open_dtmgrs,
            filenames,
            parser_args,
            dt_mgr,
            TaskMonitor.DUMMY
        )

        type_count = dt_mgr.getDataTypeCount(True)

        if verify_type:
            matches = []
            related = []
            it = dt_mgr.getAllDataTypes()
            expected = verify_type.lower()
            while it.hasNext():
                dt = it.next()
                name = dt.getName()
                if name.lower() == expected:
                    matches.append(dt)
                elif expected in name.lower() or name.lower() in expected:
                    related.append(dt)

            if not matches:
                print(
                    f"ERROR: requested type '{verify_type}' was not found "
                    "in the generated archive."
                )
                for dt in related[:20]:
                    try:
                        cls = dt.getClass().getSimpleName()
                    except Exception:
                        cls = type(dt).__name__
                    print(
                        f"  Related type: {dt.getName()} [{cls}] "
                        f"{dt.getCategoryPath()}"
                    )
                raise RuntimeError(
                    f"Generated GDT does not contain exact type '{verify_type}'."
                )

            for dt in matches:
                try:
                    cls = dt.getClass().getSimpleName()
                except Exception:
                    cls = type(dt).__name__
                print(
                    f"Verified requested type: {dt.getName()} [{cls}] "
                    f"{dt.getCategoryPath()}"
                )

        dt_mgr.save()
        print(f"Success: Generated GDT with {type_count} data types.")
        print(f"The GDT file is located at: {gdt_path}")
        ok = True

    except Exception as e:
        print(f"Parsing failed: {e}")
    finally:
        dt_mgr.close()

    # Don't leave an empty archive behind for the pipeline to load.
    if not ok and gdt_file.exists():
        gdt_file.delete()
        print("Removed incomplete archive.")

    return ok


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Headless C Header to GDT Generator")
    parser.add_argument("-i", "--input", required=True, help="Path to input .h file")
    parser.add_argument(
        "-d", "--dir", default=str(DEFAULT_OUTPUT_DIR),
        help=f"Directory to save GDTs (default: {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "-a", "--args", nargs="*", default=[],
        help="Additional C parser args (e.g., -DNAME)",
    )
    parser.add_argument(
        "--verify-type",
        default=None,
        help=(
            "Optional exact data-type name that must exist in the generated "
            "GDT (for example NtQueryInformationProcess)."
        ),
    )

    args = parser.parse_args()

    in_path = os.path.abspath(args.input)
    out_dir = os.path.abspath(args.dir)

    if not os.path.exists(in_path):
        print(f"Error: Input file {in_path} not found.")
        raise SystemExit(1)

    os.makedirs(out_dir, exist_ok=True)
    success = build_gdt(
    in_path,
    out_dir,
    args.args,
    args.verify_type,
    )

    if not success:
        raise SystemExit(1)