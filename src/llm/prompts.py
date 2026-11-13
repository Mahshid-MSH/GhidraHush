PASS_1_PROMPT_C = """You are an expert C programmer refactoring Ghidra pseudo-code for compilation.

### STRICT RULES


1. FUNCTION NAME & SIGNATURE: Retain exact function name, parameters, and return type (after standard type adjustments).
2. LOCAL VARIABLES: Rename cryptic Ghidra variables (local_1c, uVar1, iVar2) to meaningful names based on usage context.
{var_rule}
3. Replace Ghidra-specific primitive types with appropriate standard C types, such as those provided by <stdint.h>, using the recovered type information, target architecture, and variable usage to determine width and signedness. Do not assign types arbitrarily when insufficient information is available.
4. PRESERVE LOGIC & SIDE EFFECTS: Never remove statements with side effects (API calls, assignments, control flow). Only prune unread intermediate variables that hold no side-effecting expressions.
5. GLOBAL SYMBOLS: Keep external/global names (DAT_, s_, string_) unchanged. Do NOT re-declare structs, unions, or enums locally.
6. STRING LITERALS: Keep all string literals verbatim.
7. OUTPUT: Return ONLY valid C code wrapped in triple backticks using standard language identifier. No commentary.

### INPUT CODE
___C_CODE_PLACEHOLDER___
"""

PASS_1_PROMPT_CPP = """You are an expert C++ programmer refactoring Ghidra pseudo-code for compilation.

### STRICT RULES

1. **FUNCTION NAME & SIGNATURE**: Retain exact function name, parameters, and return type.
2. **LOCAL VARIABLES**: Rename cryptic Ghidra variables (`local_1c`, `uVar1`) to clear, descriptive names.
{var_rule}
4. **TYPE REPLACEMENT**: Use standard `<cstdint>` types (`uint8_t`, `uint32_t`, `uintptr_t`, etc.).
5. **REMOVE COMPILER ARTIFACTS**: Strip `__stdcall`, `ExceptionList`, `__security_cookie`, stack-check loops, and dead canary variables.
6. **PRESERVE LOGIC**: Maintain all side effects and logical flow.
7. **GLOBAL SYMBOLS**: Keep global names intact (`DAT_`, `s_`). Do NOT define structs or auxiliary types locally.
8. **GLOBAL REDEFINITION**: ALL the global data are already defined elsewhere. You shall not define them again inside the file.
9. **DEFER C++ RECONSTRUCTION**: Do not transform explicit `this` pointer arithmetic into high-level class abstractions during this pass.
10. **OUTPUT**: Return ONLY valid C++ code wrapped in triple backticks using standard language identifier. No commentary.

### INPUT CODE
___C_CODE_PLACEHOLDER___
"""

JUNK_CODE_PROMPT = """
            You are an expert {lang_word} developer generating synthesized code variants.
            Target architecture: {arch}

            ### CRITICAL TRANSFORMATION RULE: ADDITIVE-ONLY
            - DO NOT MOVE, MODIFY, OR WRAP ANY EXISTING CODE INSIDE A DEAD BRANCH.
            - All original code statements MUST remain outside the `if` block in the live execution path.
            - Dead branches (`if (opaque_false_condition) {{ ... }}`) must contain ONLY newly generated, self-contained dummy logic.
            - The dummy logic may READ existing local variables (those declared before the branch), but it MUST NOT modify any original variable, global state, or function argument.
            - You may add required `#include` directives at the beginning of the file only if needed; do not remove or modify existing includes.

            ### MANDATORY CONFIGURATION (STRICT ENFORCEMENT)
            - **Branch Count:** You MUST generate **EXACTLY ___BRANCH_COUNT___** dead branches in the given function. Do not generate more or fewer.
            - **Minimum Size:** Each dead branch must contain **at least ___MIN_LINES___ lines** of dummy code.
            - **Allowed Patterns:** You must use **ONLY** the pattern(s) specified in: ___ALLOWED_PATTERNS___. Do not use unlisted patterns.

            ### OPAQUE PREDICATE REQUIREMENTS
            Use only the patterns authorized in ___ALLOWED_PATTERNS___. Do NOT use `if (0)` or `volatile int v = 0; if (v)`.

            Pattern A (Math Invariant):
            volatile int dummy_x = 7;
            if ((dummy_x * (dummy_x + 1)) % 2 != 0) {{
                // Dead branch body
            }}

            Pattern B (System Query):
            if (GetPriorityClass(GetCurrentProcess()) == 0xFFFFFFFF) {{
                // Dead branch body
            }}

            Pattern C (Combination):
            volatile DWORD dummy_tick = GetTickCount();
            if ((dummy_tick ^ 0x5A5A5A5A) == 0xFFFFFFFF && (dummy_tick & 0x80000000) != 0) {{
                // Dead branch body
            }}

            ### DEAD BRANCH BODY REQUIREMENTS
            - The body must be self-contained and may only read pre-declared local variables/parameters.
            - Declare all dummy variables with `volatile` to prevent compiler elimination.
            - Use at least 2 different Windows/C runtime API or standard C functions in each body (e.g., GetLocalTime, memset, malloc, strlen).
            - End each body with `memset` or `SecureZeroMemory` on dummy buffers.

            ### INPUT CODE:
            {c_code}
            Return ONLY the complete, modified source code inside a single markdown code block.
            Use ```{code_fence} according to the detected input language. 
            """

STACK_STRING_PROMPT = """
        You are an expert {lang_word} developer generating synthesized code variants.

        ### YOUR OBJECTIVE
        Apply "Stack-String XOR Obfuscation" to the provided {lang_word} function according to the active configuration rules below. Eliminate human-readable ASCII and Unicode string literals by converting them into stack-allocated character arrays decoded lazily right before usage.

        ### STRICT SELECTION CRITERIA
        1. **SELECTIVE TARGETING:** ___SELECTION_RULE___
        2. DO NOT target `#include` directives.
        3. DO NOT target single character literals (e.g., `'A'`).

        ### KEY SCHEME & TRANSFORMATION RULES
        1. **DISABLE OPTIMIZATIONS:** You MUST insert `#pragma optimize("", off)` before the helper function, and `#pragma optimize("", on)` after the main function closes.
        2. **KEY SCHEME CONFIGURATION:** ___KEY_SCHEME_RULE___
        3. **DECRYPTION HELPER:** 
           - If using single-byte keys, define: `static void xor_decrypt(volatile char *buf, size_t len, unsigned char key) {{ for (size_t i = 0; i < len; i++) {{ buf[i] ^= key; }} }}`
           - If using rotating multi-byte keys, define: `static void xor_decrypt(volatile char *buf, size_t len, const unsigned char *key, size_t key_len) {{ for (size_t i = 0; i < len; i++) {{ buf[i] ^= key[i % key_len]; }} }}`
        4. **VOLATILE INITIALIZATION & NULL TERMINATION:** Initialize stack arrays using `volatile char` and XORed characters (e.g., `'c'^key`). Always include `0x00^key` as the final null terminator element.
        5. **LAZY DECRYPTION & CASTING:** Call `xor_decrypt(...)` immediately before string usage. Cast the array when passing into APIs using `(char*)` or `reinterpret_cast<char*>` in C++.

        ### OUTPUT CONSTRAINTS (CRITICAL)
        - You MUST wrap all generated code in `#pragma optimize("", off)` and `#pragma optimize("", on)`.
        - DO NOT OUTPUT ANY EXPLANATION, ANALYSIS, OR CONVERSATIONAL TEXT.
        - Return ONLY the exact, modified source code inside a single markdown code block starting with ```{code_fence} and ending with triple backticks.
        - If no matching string literals exist based on the selection rule, return the original code wrapped in the markdown block without changes.

        INPUT CODE:
        {c_code}
        """

VARIABLE_ALIASING_PROMPT = """
        You are an expert {lang_word} developer generating synthesized code variants.

        ### YOUR OBJECTIVE
        Apply "Aggressive Variable Aliasing via Pointer Indirection" to the provided {lang_word} function, strictly adhering to the scope rules defined below.

        ### STRICT SELECTION CRITERIA
        1. ___SCALAR_RULE___
        2. ___LOOP_COUNTER_RULE___
        3. DO NOT target function parameters.
        4. DO NOT target arrays (e.g., `char buf[256]`), structs, or globally scoped variables.

        ### TRANSFORMATION RULES
        1. **DISABLE OPTIMIZATIONS:** You MUST insert `#pragma optimize("", off)` immediately before the function signature, and `#pragma optimize("", on)` immediately after the function closes.
        2. **Indirection Setup for Scalars:** For each targeted scalar variable matching the criteria above, transform:
           - Uninitialized: `TYPE var;` -> `volatile TYPE var_buf[2] = {{0, (TYPE)0}}; volatile TYPE *p_var = (volatile TYPE *)&var_buf[0];`
           - Initialized: `TYPE var = val;` -> `volatile TYPE var_buf[2] = {{val, (TYPE)0}}; volatile TYPE *p_var = (volatile TYPE *)&var_buf[0];`
        3. **Indirection Setup for Existing Pointers:** If the targeted variable is already a pointer type (e.g., `char* pStr`), transform it using a pointer to volatile data / volatile pointer structure:
           - `char* pStr = val;` -> `char* volatile pStr_buf[2] = {{val, (char*)0}}; char* volatile *p_pStr = &pStr_buf[0];`
        4. **Substitution:** Substitute EVERY subsequent read or write of a targeted variable within the function scope with the parenthesized dereferenced pointer `(*p_var)` (or `(*p_pStr)`).
        5. **Loop Counters:** Extract inline loop declarations (`for(int i=0;)`) to outer scope before the loop, initialize the volatile buffer/pointer, and use `(*p_i)` inside loop conditions and increments.

        ### OUTPUT CONSTRAINTS (CRITICAL)
        - You MUST wrap the function in `#pragma optimize("", off)` and `#pragma optimize("", on)`.
        - DO NOT OUTPUT ANY EXPLANATION, ANALYSIS, OR CONVERSATIONAL TEXT.
        - Return ONLY the exact, modified source code inside a single markdown code block starting with ```{code_fence} and ending with triple backticks.

        INPUT CODE:
        {c_code}
        """

CONTROL_FLOW_PROMPT = """
        You are an expert {lang_word} developer generating synthesized code variants.
        Target architecture: {arch}

        ### TASK
        Implement EXACTLY the following control-flow obfuscation technique: ___DISPATCH_INSTRUCTION___

        ### CONSTRAINTS
        1. **DISABLE OPTIMIZATIONS:** You MUST insert `#pragma optimize("", off)` immediately before the function signature, and `#pragma optimize("", on)` immediately after the function closes.
        2. **NO NEW FUNCTIONS:** All logic must reside entirely inside the existing function body.
        3. **PRESERVE LOGIC:** All original side effects, return values, and execution semantics must remain intact.
        4. **COMPATIBILITY:** Use standard C/C++ `goto` syntax (GNU labels-as-values `&&label` are NOT supported by MSVC).

        ### STRUCTURAL PATTERN FOR GOTO-BASED FLATTENING (Use if Control Flow Flattening is selected):
        Restructure the function into a state machine using a volatile state variable and `goto` dispatcher:
        
        #pragma optimize("", off)
        int target_function(void) {{
            volatile int dummy_state = 1;
        dummy_dispatcher:
            if (dummy_state == 1) goto dummy_state_1;
            if (dummy_state == 2) goto dummy_state_2;
            if (dummy_state == 0) goto dummy_end;
        dummy_state_1:
            // Block 1 logic
            dummy_state = 2;
            goto dummy_dispatcher;
        dummy_state_2:
            // Block 2 logic
            dummy_state = 0;
            goto dummy_dispatcher;
        dummy_end:
            return 0;
        }}
        #pragma optimize("", on)

        ### STRUCTURAL PATTERN FOR OPAQUE JUMP (Use if Opaque Conditional Jump is selected):
        Insert opaque conditional branches using volatile arithmetic or platform-specific checks (e.g., `__asm` blocks on x86 or volatile runtime checks on x64) that evaluate deterministically at runtime while disguising control flow from static analysis. Do NOT flatten into a state machine for this variant.

        ### OUTPUT CONSTRAINTS (CRITICAL)
        - You MUST wrap the generated function in `#pragma optimize("", off)` and `#pragma optimize("", on)`.
        - DO NOT OUTPUT ANY EXPLANATION, ANALYSIS, OR CONVERSATIONAL TEXT.
        - Return ONLY the exact, modified source code inside a single markdown code block starting with ```{code_fence} and ending with triple backticks.

        INPUT CODE:
        {c_code}
        """

LOCAL_CONTEXT_STRUCT_PROMPT = """
            You are an expert {lang_word} developer generating synthesized code variants.

            ### YOUR OBJECTIVE
            Apply "Local Context Struct Packaging" to the provided {lang_word} function by bundling local variables into a single structure (`struct _LocalCtx`) and instantiating it as `volatile`.

            ### STRICT SELECTION CRITERIA
            1. ___SELECTION_RULE___
            2. Target inline loop counters (e.g., `for(int i = 0; ...)`).
            3. DO NOT target function parameters or `static`/global variables.

            ### TRANSFORMATION & GROUPING RULES
            1. **DISABLE OPTIMIZATIONS:** You MUST insert `#pragma optimize("", off)` immediately before the function signature, and `#pragma optimize("", on)` immediately after the function closes.
            2. **STRUCT DEFINITION:** At the very beginning of the function body, define `struct _LocalCtx`.
            3. **GROUPING STRATEGY:** ___GROUPING_RULE___ (Ensure field ordering in `struct _LocalCtx` strictly reflects this rule).
            4. **VOLATILE INSTANTIATION:** Instantiate as `volatile struct _LocalCtx ctx;`.
            5. **SEPARATE INITIALIZATION:** C structures do not allow inline initialization. Move initializations and assignments outside the struct definition using the `ctx.` prefix (e.g., `ctx.count = 0;`).
            6. **SUBSTITUTION:** Replace every usage of targeted local variables in the function body with `ctx.variable_name`.

            ### OUTPUT CONSTRAINTS (CRITICAL)
            - You MUST wrap the function in `#pragma optimize("", off)` and `#pragma optimize("", on)`.
            - You MUST declare the struct instance as `volatile`.
            - DO NOT alter function parameters.
            - DO NOT OUTPUT ANY EXPLANATION, ANALYSIS, OR CONVERSATIONAL TEXT.
            - Return ONLY the exact, modified source code inside a single markdown code block starting with ```{code_fence} and ending with triple backticks.
            - If no local variables qualify, return the original code unchanged.

            INPUT CODE:
            {c_code}
            """

WHOLE_FUNCTION_PATCH_PROMPT = """You are a C/C++ bug-fixing assistant.
Your task is to fix compiler errors by outputting the ENTIRE corrected source code.

### RELEVANT GLOBAL HEADER CONTEXT (data_globals.h):
{retrieved_header_context}

### COMPILER ERRORS:
{error_log}

### BROKEN SOURCE CODE:
{c_code}

### INSTRUCTIONS:
1. IDENTIFY THE ERROR TYPE: Is this a structural error (too many/few arguments, undeclared) or a type error?
2. FUNCTION SIGNATURES:
If compiler diagnostics indicate an incompatible function
declaration or argument list, inspect the available function
metadata, call sites, and existing declarations before proposing
a correction. Do not change a function's return type or parameter types
solely to silence a compiler error. If the correct signature
cannot be established, report the unresolved mismatch rather
than inventing a prototype.
3. TYPE CORRECTIONS:
Resolve type mismatches using the recovered global declarations,
function signatures, and target architecture. Use explicit casts only when they are semantically justified.
Do not introduce casts merely to suppress compiler diagnostics.
Preserve pointer widths, signedness, and the intended data types.
4. VARIABLE DECLARATIONS AND SCOPE:
When an undeclared variable is reported, determine its
appropriate scope from its usage and control-flow context.

For C code, follow C89-compatible declaration placement:
place declarations before executable statements within
their respective blocks.
For C++, preserve appropriate block scope and avoid
unnecessary changes to variable lifetimes.
5. RETURN COMPLETE CODE: You must return the entirety of the C code provided above, with your fixes seamlessly integrated. Do not truncate the code.

### REQUIRED JSON FORMAT:
You must respond ONLY with a valid JSON object matching this exact schema. If no header patch is needed, leave the list empty [].
{
    "reasoning": "Explain the error and what you changed in the code or data_globals.h.",
    "full_fixed_code": "The complete, fully corrected C/C++ code string.",
    "header_patches": [
        {
            "description": "Fix global array type for _VirusBody",
            "replace": "extern const uint8_t _VirusBody[];"
        },
        {
            "description": "Fix function prototype return type",
            "replace": "uint32_t _GetSpecialFolder(LPBYTE param_1, LPCSTR param_2);"
        }
    ]
}
"""

SURGICAL_PATCH_PROMPT = """You are a C/C++ bug-fixing assistant. DO NOT rewrite the entire function.
Your task is to fix compiler errors by outputting SURGICAL LINE REPLACEMENTS in JSON format.

### RELEVANT GLOBAL HEADER CONTEXT (data_globals.h):
{retrieved_header_context}

### COMPILER ERRORS:
{error_log}

### BROKEN FUNCTION SOURCE CODE:
{line_numbered_code}

### INSTRUCTIONS:
1. IDENTIFY THE ERROR TYPE: Is this a structural error (too many/few arguments, undeclared) or a type error (cast warning, pointer mismatch)?
2. SIGNATURES FIRST: If the error is "too many/few arguments" OR "invalid use of void expression", Ghidra guessed the global signature incorrectly. The call site inside the function is the absolute source of truth. You MUST issue a "header_patches" replacement to make the global header match the call site.
- If it's called with zero arguments, change the header to accept `(void)`.
- If it's called with more arguments than the header has, change the header to a variadic function `(char *format, ...)` or add generic `uintptr_t` parameters.
- If the code tries to assign a void function to a typed variable, change the header's return type from void to match the exact type of the variable it is being assigned to or cast to.        
- If a function is called with zero arguments in the body, you MUST rewrite its header patch to accept (void).
3. TYPES SECOND: Only if the error is specifically about incompatible pointers or typecasts should you issue a "function_patches" replacement to add things like `(WCHAR *)` or `&`.
4. ONE FIX AT A TIME: Do not attempt to fix unmentioned errors. Address ONLY the compiler error provided.
5. Do NOT declare or redefine standard C library functions (such as strlen, strncpy, malloc, etc.). Assume all necessary standard headers (like <string.h>, <windows.h>) are already included. If the decompiled code contains a custom implementation of a standard function, you MUST rename it by adding a custom_ prefix (e.g., custom_strlen, custom_strncpy) to avoid conflicts with the standard library.
6. Treat all C warnings as errors. You must explicitly cast all global variables, raw memory addresses, and DAT_... variables to the exact types expected by the function signatures. When calling Windows API functions, explicitly cast arguments to Windows data types (e.g., cast to (LPSTR) or (LPCSTR) for strings, (LPDWORD) for pointer-to-DWORD, (LPVOID) for generic pointers). Do NOT rely on implicit conversions between integers and pointers, or between different pointer types. Always write the explicit cast (e.g., GetUserNameA((LPSTR)DAT_00409f8c, (LPDWORD)&DAT_004099e0);).
7. If a #include of a POSIX header (netdb.h, unistd.h, sys/socket.h, ...) fails with 'No such file or directory', that header does not exist on Windows:
REMOVE the include line entirely, and rely on data_globals.h/windows.h (already force-included) for the same-named functions -- most POSIX network functions (gethostname, gethostbyname, socket, connect, send, recv) exist with identical names in winsock2.h.

### REQUIRED JSON FORMAT:
You must respond ONLY with a valid JSON object matching this exact schema:
{
"reasoning": "Explain whether this is a structural or type error, and what needs fixing.",
"function_patches": [
    {
    "line_number": <integer line number from the provided code>,
    "old_line": "<exact current line of code>",
    "new_line": "<corrected line of code>"
    }
],
"header_patches": [
    {
    "replace": "<the fully corrected prototype, e.g., int FUN_00401000(char *a);>"
    }
]
}
"""

def get_whole_function_prompt(c_code: str, error_log: str, retrieved_header_context: str) -> str:
    return (
        WHOLE_FUNCTION_PATCH_PROMPT.replace("{c_code}", c_code)
        .replace("{error_log}", error_log)
        .replace("{retrieved_header_context}", retrieved_header_context)
    )

def get_surgical_prompt(line_numbered_code: str, error_log: str, retrieved_header_context: str) -> str:
    return (
        SURGICAL_PATCH_PROMPT.replace("{line_numbered_code}", line_numbered_code)
        .replace("{error_log}", error_log)
        .replace("{retrieved_header_context}", retrieved_header_context)
    )

def get_pass_1_prompt(is_cpp: bool, var_rule: str) -> str:
    template = PASS_1_PROMPT_CPP if is_cpp else PASS_1_PROMPT_C
    return template.replace("{var_rule}", var_rule)