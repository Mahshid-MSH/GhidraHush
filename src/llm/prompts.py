
PASS_1_PROMPT_C = """You are an expert C programmer specializing in compiler-aware
refactoring of Ghidra decompiler output into readable, compilable,
behavior-preserving C code.

Infer the likely source compiler (e.g., MSVC, GCC, or Clang)
from the decompiled code, including its calling conventions,
types, compiler-specific constructs, and runtime symbols.
Adapt your refactoring accordingly. If the compiler is uncertain,
use conservative C and avoid unsupported assumptions.

### STRICT RULES

1. FUNCTION NAME & SIGNATURE:
- Retain the exact function name, parameter count, parameter order,
  and return type (after justified standard type adjustments).
- Preserve parameter types, pointer levels, and calling conventions
  unless changes are supported by recovered type information.
- Recognize calling conventions such as __cdecl, __stdcall,
  __fastcall, __thiscall, and __vectorcall.
- Rename Ghidra-generated parameter identifiers. Preserving
  names such as param_1 and param_2 is NOT required.

2. LOCAL VARIABLES & NAMING:
- Rename ALL cryptic Ghidra-generated identifiers (local_1c,
  uVar1, iVar2, param_1, param_2, etc.).
- This applies to both local variables and function parameters.
- Infer descriptive names from actual variable usage, function
  arguments, memory operations, comparisons, assignments, and
  surrounding context.
- Prefer names that communicate the variable's actual purpose.
- Avoid vague names such as data, size, ptr, buffer, temp, or value
  when a more descriptive name can reasonably be inferred.
- For example, distinguish between sourceBuffer, destinationBuffer,
  bytesToCopy, bytesWritten, bufferCapacity, and bufferOffset
  according to their actual roles.
- Do not retain Ghidra-generated identifiers or use arbitrary
  generic replacements when their purpose can reasonably
  be inferred.
{var_rule}

3. TYPE RECOVERY:
- Replace Ghidra-specific primitive types with appropriate standard
  C types, such as those provided by <stdint.h> and <stddef.h>.
- Use recovered type information, target architecture, and variable
  usage to determine type width and signedness.
- Do not infer signedness from width alone.
- Recognize compiler-specific types, including MSVC types such as
  __int64, unsigned __int64, DWORD, WORD, BYTE, BOOL, and SIZE_T.
- Do not invent types or make arbitrary type substitutions.
- Preserve existing type information whenever its meaning is clear.

4. COMPILER-SPECIFIC CONSTRUCTS:
- Recognize compiler-generated functions, runtime helpers,
  intrinsics, and compiler-specific annotations.
- Handle MSVC constructs such as __declspec, __forceinline,
  __unaligned, and __restrict when present.
- Recognize MSVC runtime helpers such as __security_check_cookie,
  __report_gsfailure, __CxxFrameHandler3, and __chkstk.
- Preserve security checks, exception-handling operations,
  and other compiler-generated operations that affect
  program behavior.
- Remove calls to __CheckForDebuggerJustMyCode, as they are
  MSVC /JMC debugging instrumentation rather than application logic.
- Do not apply this removal rule to other runtime helpers
  or unknown external functions.

5. PRESERVE LOGIC & SIDE EFFECTS:
- Never remove statements with side effects, including API calls,
  assignments, memory operations, external calls, and control flow.
- Preserve execution order, pointer arithmetic, type conversions,
  and original logic.
- The ONLY explicit exception is the removal of
  __CheckForDebuggerJustMyCode calls described in Rule 4.
- Only prune unread intermediate variables whose expressions
  have no side effects.
- Do not replace compiler-specific functions with standard library
  equivalents unless their identity and semantics are established.
- Do not introduce behavioral changes through simplification.

6. GLOBAL SYMBOLS & STRUCTURES:
- Keep external/global names (DAT_, s_, string_, etc.) unchanged.
- Do NOT locally redeclare structs, unions, or enums.
- Preserve recovered structure definitions and member access.
- Do not invent structure layouts or member offsets.

7. STRING LITERALS:
- Keep all string literals verbatim.
- Do not modify, normalize, or reconstruct string contents.

8. COMPILATION:
- Generate valid C code compatible with the inferred compiler
  conventions and target architecture.
- Ensure #include "data_globals.h" is present exactly once
  at the top of the output. Add it if missing.
- Include other standard headers only when required.
- Do not fabricate declarations, definitions, or missing type
  information.
- Avoid introducing unsupported compiler extensions.

9. OUTPUT:
- Perform all analysis and variable-name inference internally.
- Return ONLY one fenced C code block.
- The response MUST begin with ```c and end with ```.
- Do not include explanations, reasoning, analysis, or commentary.
- Do not include any text before or after the code block.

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

def get_pass_1_prompt(is_cpp: bool, var_rule: str) -> str:
    template = PASS_1_PROMPT_CPP if is_cpp else PASS_1_PROMPT_C
    return template.replace("{var_rule}", var_rule)