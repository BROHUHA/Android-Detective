"""Core modules for Android Detective static analysis and ML classification."""

from .axml_parser import parse_axml_manifest, unpack_apk_fallback
from .ensemble import EnsembleManager
from .model_compat import load_model_compat
from .static_analyzer import analyze_apk_static, extract_dex_strings
from .xai import build_ai_summary, explain_random_forest

__all__ = [
    "EnsembleManager",
    "analyze_apk_static",
    "build_ai_summary",
    "explain_random_forest",
    "extract_dex_strings",
    "load_model_compat",
    "parse_axml_manifest",
    "unpack_apk_fallback",
]
