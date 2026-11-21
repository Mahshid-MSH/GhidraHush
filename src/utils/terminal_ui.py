"""Small, dependency-free terminal presentation helpers."""

import os
import sys


class T:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[96m"
    BLUE = "\033[94m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    MAGENTA = "\033[95m"


def enabled():
    return sys.stdout.isatty() or os.environ.get("GHIDRAHUSH_FORCE_COLOR") == "1"


def c(code, text):
    return f"{code}{text}{T.RESET}" if enabled() else text


def rule(title="", width=72, char="─"):
    if title:
        title = f" {title} "
        remaining = max(0, width - len(title))
        left = remaining // 2
        right = remaining - left
        print(c(T.CYAN, char * left + title + char * right))
    else:
        print(c(T.CYAN, char * width))


def title(text, stage=None):
    prefix = f" STAGE {stage} " if stage is not None else ""
    print()
    rule(prefix + text)


def step(number, text):
    print(c(T.BOLD + T.CYAN, f"[{number:02d}]") + " " + c(T.BOLD, text))


def success(text):
    print(c(T.GREEN, "  ✓ ") + c(T.BOLD, text))


def warning(text):
    print(c(T.YELLOW, "  ! ") + c(T.BOLD, text))


def error(text):
    print(c(T.RED, "  ✗ ") + c(T.BOLD, text))


def info(text):
    print(c(T.BLUE, "  › ") + text)


def key_value(key, value):
    print("  " + c(T.DIM, f"{key}:".ljust(18)) + c(T.BOLD, str(value)))


def summary(rows):
    rule("SUMMARY")
    for key, value, status in rows:
        if status == "success":
            mark = c(T.GREEN, "✓")
        elif status == "warning":
            mark = c(T.YELLOW, "!")
        elif status == "error":
            mark = c(T.RED, "✗")
        else:
            mark = c(T.CYAN, "•")
        print(f"  {mark} {c(T.BOLD, key)}: {value}")
