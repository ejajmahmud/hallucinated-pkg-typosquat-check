"""Detects typosquatted and hallucinated (slopsquatted) package imports in Python/JS code."""
import ast
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Iterable, List, Optional, Set, Tuple


_PYTHON_STDLIB_39_FALLBACK = frozenset({
    "abc", "aifc", "argparse", "array", "ast", "asynchat", "asyncio", "asyncore",
    "atexit", "audioop", "base64", "bdb", "binascii", "binhex", "bisect", "builtins",
    "bz2", "calendar", "cgi", "cgitb", "chunk", "cmath", "cmd", "code", "codecs",
    "codeop", "collections", "colorsys", "compileall", "concurrent", "configparser",
    "contextlib", "contextvars", "copy", "copyreg", "cProfile", "crypt", "csv",
    "ctypes", "curses", "dataclasses", "datetime", "dbm", "decimal", "difflib",
    "dis", "distutils", "doctest", "email", "encodings", "ensurepip", "enum",
    "errno", "faulthandler", "fcntl", "filecmp", "fileinput", "fnmatch", "formatter",
    "fractions", "ftplib", "functools", "gc", "getopt", "getpass", "gettext", "glob",
    "graphlib", "grp", "gzip", "hashlib", "heapq", "hmac", "html", "http", "imaplib",
    "imghdr", "imp", "importlib", "inspect", "io", "ipaddress", "itertools", "json",
    "keyword", "lib2to3", "linecache", "locale", "logging", "lzma", "mailbox",
    "mailcap", "marshal", "math", "mimetypes", "mmap", "modulefinder", "msilib",
    "msvcrt", "multiprocessing", "netrc", "nis", "nntplib", "numbers", "operator",
    "optparse", "os", "ossaudiodev", "parser", "pathlib", "pdb", "pickle",
    "pickletools", "pipes", "pkgutil", "platform", "plistlib", "poplib", "posix",
    "pprint", "profile", "pstats", "pty", "pwd", "py_compile", "pyclbr", "pydoc",
    "queue", "quopri", "random", "re", "readline", "reprlib", "resource", "rlcompleter",
    "runpy", "sched", "secrets", "select", "selectors", "shelve", "shlex", "shutil",
    "signal", "site", "smtpd", "smtplib", "sndhdr", "socket", "socketserver", "spwd",
    "sqlite3", "ssl", "stat", "statistics", "string", "stringprep", "struct",
    "subprocess", "sunau", "symbol", "symtable", "sys", "sysconfig", "syslog",
    "tabnanny", "tarfile", "telnetlib", "tempfile", "termios", "test", "textwrap",
    "threading", "time", "timeit", "tkinter", "token", "tokenize", "trace",
    "traceback", "tracemalloc", "tty", "turtle", "turtledemo", "types", "typing",
    "unicodedata", "unittest", "urllib", "uu", "uuid", "venv", "warnings", "wave",
    "weakref", "webbrowser", "winreg", "winsound", "wsgiref", "xdrlib", "xml",
    "xmlrpc", "zipapp", "zipfile", "zipimport", "zlib", "zoneinfo",
})

PYTHON_STDLIB: frozenset = frozenset(getattr(sys, "stdlib_module_names", _PYTHON_STDLIB_39_FALLBACK))

NODE_BUILTINS = frozenset({
    "assert", "buffer", "child_process", "cluster", "crypto", "dgram", "dns",
    "events", "fs", "http", "http2", "https", "net", "os", "path", "perf_hooks",
    "process", "querystring", "readline", "stream", "timers", "tls", "tty",
    "url", "util", "v8", "vm", "worker_threads", "zlib",
})

DEFAULT_PYPI_ALLOWLIST = frozenset({
    "requests", "httpx", "aiohttp", "fastapi", "flask", "django", "pydantic",
    "numpy", "pandas", "scipy", "torch", "transformers", "openai", "anthropic",
    "sqlalchemy", "pytest", "uvicorn", "click", "typer", "rich", "pyyaml",
    "cryptography", "boto3", "pillow", "beautifulsoup4", "lxml", "redis",
    "celery", "scikit-learn", "matplotlib", "mcp", "google-genai", "python-dotenv",
    "pyjwt", "opencv-python", "pycryptodome",
})

_PY_IMPORT_ALIASES: Dict[str, str] = {
    "yaml": "pyyaml",
    "bs4": "beautifulsoup4",
    "pil": "pillow",
    "sklearn": "scikit-learn",
    "dotenv": "python-dotenv",
    "jwt": "pyjwt",
    "cv2": "opencv-python",
    "crypto": "pycryptodome",
}

DEFAULT_NPM_ALLOWLIST = frozenset({
    "express", "react", "next", "axios", "lodash", "zod", "typescript", "vitest",
    "jest", "chalk", "commander", "dotenv", "openai", "@anthropic-ai/sdk",
    "@modelcontextprotocol/sdk", "uuid", "fastify", "prisma", "tailwindcss",
})

_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"""
)


class SlopsquattingError(ValueError):
    """Raised when source code cannot be parsed for import extraction."""


class PackageRiskLevel(str, Enum):
    SAFE_STDLIB = "SAFE_STDLIB"
    SAFE_LOCAL = "SAFE_LOCAL"
    SAFE_ALLOWLISTED = "SAFE_ALLOWLISTED"
    TYPOSQUAT_SUSPECT = "TYPOSQUAT_SUSPECT"
    UNVERIFIED_SLOPSQUAT_RISK = "UNVERIFIED_SLOPSQUAT_RISK"


@dataclass(frozen=True)
class PackageFinding:
    package: str
    normalized: str
    line: int
    risk_level: PackageRiskLevel
    closest_match: Optional[str] = None
    edit_distance: Optional[int] = None
    detail: str = ""


@dataclass
class ImportAuditReport:
    lang: str
    total_imports: int
    passed: bool
    findings: List[PackageFinding] = field(default_factory=list)
    flagged_packages: List[str] = field(default_factory=list)


def normalize_pkg_name(name: str, lang: str = "python") -> str:
    clean = name.strip()
    if lang == "python":
        norm = re.sub(r"[-_.]+", "-", clean).lower()
        return _PY_IMPORT_ALIASES.get(norm, norm)
    return clean.lower()


def levenshtein_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def extract_imports(code: str, lang: str = "python") -> List[Tuple[str, int]]:
    """Extract top-level external/stdlib package names and line numbers from Python or JS code."""
    results: List[Tuple[str, int]] = []
    if lang == "python":
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            raise SlopsquattingError(f"Python syntax error at line {exc.lineno}: {exc.msg}") from exc
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    results.append((alias.name.split(".")[0], node.lineno))
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                results.append((node.module.split(".")[0], node.lineno))
        return results

    if lang in ("js", "javascript", "ts", "typescript"):
        for m in _JS_IMPORT_RE.finditer(code):
            spec = m.group(1) or m.group(2) or ""
            if spec.startswith(("./", "../", "/")):
                continue
            line = code[:m.start()].count("\n") + 1
            if spec.startswith("node:"):
                results.append((spec, line))
            elif spec.startswith("@"):
                parts = spec.split("/")
                results.append(("/".join(parts[:2]), line))
            else:
                results.append((spec.split("/")[0], line))
        return results

    raise SlopsquattingError(f"Unsupported language: {lang!r}")


class HallucinationAuditor:
    """Audits AI-generated Python/JS imports against stdlib, allowlists, and typosquats."""

    def __init__(
        self,
        allowlist: Optional[Iterable[str]] = None,
        local_modules: Optional[Iterable[str]] = None,
        max_edit_distance: int = 2,
    ) -> None:
        self.custom_allowlist = set(allowlist) if allowlist is not None else None
        self.local_modules = {m.lower() for m in (local_modules or ())}
        self.max_edit_distance = max_edit_distance

    def _find_closest(self, norm: str, pool: Iterable[str]) -> Tuple[Optional[str], Optional[int]]:
        best_pkg: Optional[str] = None
        best_dist: Optional[int] = None
        for candidate in pool:
            if abs(len(candidate) - len(norm)) > self.max_edit_distance:
                continue
            d = levenshtein_distance(norm, candidate)
            if 0 < d <= self.max_edit_distance and (best_dist is None or d < best_dist):
                best_dist = d
                best_pkg = candidate
        return best_pkg, best_dist

    def audit_code(self, code: str, lang: str = "python") -> ImportAuditReport:
        imports = extract_imports(code, lang=lang)
        is_py = lang == "python"
        default_pool = DEFAULT_PYPI_ALLOWLIST if is_py else DEFAULT_NPM_ALLOWLIST
        allowlist = {normalize_pkg_name(p, "python" if is_py else "js") for p in (self.custom_allowlist if self.custom_allowlist is not None else default_pool)}

        findings: List[PackageFinding] = []
        flagged: List[str] = []

        for raw_pkg, line in imports:
            if is_py and raw_pkg in PYTHON_STDLIB:
                findings.append(PackageFinding(raw_pkg, raw_pkg, line, PackageRiskLevel.SAFE_STDLIB, detail="Python stdlib"))
                continue
            if not is_py and (raw_pkg.startswith("node:") or raw_pkg in NODE_BUILTINS):
                findings.append(PackageFinding(raw_pkg, raw_pkg, line, PackageRiskLevel.SAFE_STDLIB, detail="Node.js builtin"))
                continue
            if raw_pkg.lower() in self.local_modules:
                findings.append(PackageFinding(raw_pkg, raw_pkg.lower(), line, PackageRiskLevel.SAFE_LOCAL, detail="Local project module"))
                continue

            norm = normalize_pkg_name(raw_pkg, "python" if is_py else "js")
            if norm in allowlist:
                findings.append(PackageFinding(raw_pkg, norm, line, PackageRiskLevel.SAFE_ALLOWLISTED, detail="Verified allowlist package"))
                continue

            closest, dist = self._find_closest(norm, allowlist)
            if closest is not None:
                flagged.append(raw_pkg)
                findings.append(PackageFinding(
                    raw_pkg, norm, line, PackageRiskLevel.TYPOSQUAT_SUSPECT,
                    closest_match=closest, edit_distance=dist,
                    detail=f"Edit distance {dist} from allowlisted {closest!r}",
                ))
            else:
                flagged.append(raw_pkg)
                findings.append(PackageFinding(
                    raw_pkg, norm, line, PackageRiskLevel.UNVERIFIED_SLOPSQUAT_RISK,
                    detail="Unverified package absent from stdlib and allowlist",
                ))

        return ImportAuditReport(
            lang=lang,
            total_imports=len(imports),
            passed=len(flagged) == 0,
            findings=findings,
            flagged_packages=flagged,
        )
