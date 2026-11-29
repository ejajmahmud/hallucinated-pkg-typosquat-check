"""Hallucinated Pkg Typosquat Check: slopsquatting and typosquatting detector for AI-generated imports."""
from .core import (
    HallucinationAuditor,
    ImportAuditReport,
    PackageFinding,
    PackageRiskLevel,
    SlopsquattingError,
    extract_imports,
    levenshtein_distance,
    normalize_pkg_name,
)
__version__ = "0.1.0"
