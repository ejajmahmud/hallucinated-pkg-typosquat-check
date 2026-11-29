"""CLI for Hallucinated Pkg Typosquat Check."""
import argparse
import json
from typing import List, Optional
from .core import HallucinationAuditor


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Check AI-generated Python/JS imports for typosquats and slopsquats")
    parser.add_argument("--file", help="Source file path to audit")
    parser.add_argument("--code", help="Inline source code string")
    parser.add_argument("--lang", default="python", choices=["python", "js", "ts"], help="Source language")
    parser.add_argument("--allow", nargs="*", default=[], help="Additional allowlisted package names")
    parser.add_argument("--demo", action="store_true", help="Run built-in slopsquatting/typosquatting demo")
    args = parser.parse_args(argv)

    if args.file and not args.demo:
        with open(args.file, "r", encoding="utf-8") as fh:
            code = fh.read()
    elif args.code and not args.demo:
        code = args.code
    else:
        code = "import json\nimport requests\nimport reqeusts\nimport fast_ai_agent_helper\n"

    auditor = HallucinationAuditor()
    if args.allow:
        base = set(auditor.custom_allowlist or ())
        from .core import DEFAULT_PYPI_ALLOWLIST, DEFAULT_NPM_ALLOWLIST
        pool = set(DEFAULT_PYPI_ALLOWLIST if args.lang == "python" else DEFAULT_NPM_ALLOWLIST)
        pool.update(args.allow)
        auditor = HallucinationAuditor(allowlist=pool)

    rep = auditor.audit_code(code, lang=args.lang)
    print(json.dumps({
        "lang": rep.lang,
        "total_imports": rep.total_imports,
        "passed": rep.passed,
        "flagged_packages": rep.flagged_packages,
        "findings": [
            {
                "package": f.package,
                "line": f.line,
                "risk_level": f.risk_level.value,
                "closest_match": f.closest_match,
                "edit_distance": f.edit_distance,
                "detail": f.detail,
            }
            for f in rep.findings
        ],
    }, indent=2))
    return 0 if rep.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
