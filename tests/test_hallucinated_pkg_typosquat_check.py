import io
import json
import unittest
from contextlib import redirect_stdout
from hallucinated_pkg_typosquat_check import (
    HallucinationAuditor,
    PackageRiskLevel,
    SlopsquattingError,
    levenshtein_distance,
)
from hallucinated_pkg_typosquat_check.cli import main as cli_main


class TestHallucinatedPkgTyposquatCheck(unittest.TestCase):
    def test_python_stdlib_and_allowlisted_pass(self):
        code = "import os\nimport json\nfrom pathlib import Path\nimport requests\nimport yaml\n"
        rep = HallucinationAuditor().audit_code(code, lang="python")
        self.assertTrue(rep.passed)
        self.assertEqual(rep.total_imports, 5)
        self.assertEqual(rep.findings[0].risk_level, PackageRiskLevel.SAFE_STDLIB)
        self.assertEqual(rep.findings[-1].risk_level, PackageRiskLevel.SAFE_ALLOWLISTED)

    def test_detects_typosquat_and_slopsquat(self):
        code = "import reqeusts\nimport pandsa\nimport hallucinated_cloud_connector\n"
        rep = HallucinationAuditor().audit_code(code, lang="python")
        self.assertFalse(rep.passed)
        levels = [f.risk_level for f in rep.findings]
        self.assertEqual(levels, [
            PackageRiskLevel.TYPOSQUAT_SUSPECT,
            PackageRiskLevel.TYPOSQUAT_SUSPECT,
            PackageRiskLevel.UNVERIFIED_SLOPSQUAT_RISK,
        ])
        self.assertEqual(rep.findings[0].closest_match, "requests")
        self.assertEqual(rep.findings[1].closest_match, "pandas")
        self.assertEqual(levenshtein_distance("reqeusts", "requests"), 2)

    def test_js_imports_and_relative_paths(self):
        js_code = "import fs from 'node:fs';\nimport axios from 'axios';\nimport axois from 'axois';\nimport localMod from './utils';\n"
        rep = HallucinationAuditor().audit_code(js_code, lang="js")
        self.assertFalse(rep.passed)
        self.assertEqual(rep.total_imports, 3)
        self.assertEqual(rep.flagged_packages, ["axois"])
        self.assertEqual(rep.findings[2].closest_match, "axios")

    def test_local_modules_and_syntax_error_handling(self):
        auditor = HallucinationAuditor(local_modules=["my_internal_pkg"])
        rep = auditor.audit_code("import my_internal_pkg\n", lang="python")
        self.assertTrue(rep.passed)
        self.assertEqual(rep.findings[0].risk_level, PackageRiskLevel.SAFE_LOCAL)
        with self.assertRaises(SlopsquattingError):
            auditor.audit_code("def broken(:", lang="python")

    def test_cli_demo_and_allow_flag(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertIn("reqeusts", data["flagged_packages"])

        ok_buf = io.StringIO()
        with redirect_stdout(ok_buf):
            rc2 = cli_main(["--code", "import custom_corp_sdk", "--allow", "custom-corp-sdk"])
        self.assertEqual(rc2, 0)


if __name__ == "__main__":
    unittest.main()
