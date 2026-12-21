"""Obfuscation check for an extension's JavaScript.

Two signals per file: Shannon entropy of the bytes (packed or encrypted code is
close to random, so it scores high) and a set of code shapes that obfuscators
and packers leave behind. Library and minified files are skipped, judged by
their path inside the package.
"""

import logging
import math
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Hashable, Iterable, List, Optional

from extension_shield.core.analyzers import BaseAnalyzer
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

# Entropy, in bits per byte, at which a file is low, medium or high risk.
ENTROPY_BANDS = ((7.5, "high"), (6.5, "medium"), (5.5, "low"))

# name: (regular expression, label, risk)
CODE_SHAPES: Dict[str, tuple] = {
    "eval_usage": (r"\beval\s*\(", "Dynamic code execution via eval()", "high"),
    "function_constructor": (r"\bnew\s+Function\s*\(", "Dynamic function creation", "high"),
    "hex_strings": (r"\\x[0-9a-fA-F]{2}", "Hex-encoded strings", "medium"),
    "unicode_escapes": (r"\\u[0-9a-fA-F]{4}", "Unicode escape sequences", "low"),
    "base64_blob": (r"[A-Za-z0-9+/]{50,}={0,2}", "Large Base64-encoded data", "medium"),
    "string_array": (
        r"\[\s*['\"][^'\"]+['\"]\s*(,\s*['\"][^'\"]+['\"]){10,}\s*\]",
        "Large string array (common in obfuscators)",
        "medium",
    ),
    "jsfuck_pattern": (r"[\[\]!+]{20,}", "JSFuck-style obfuscation", "high"),
    "char_code_array": (r"String\.fromCharCode\s*\([^)]{20,}\)", "String building from char codes", "medium"),
    "packed_code": (
        r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)",
        "Dean Edwards packer signature",
        "high",
    ),
    "obfuscator_io": (r"_0x[a-f0-9]{4,}", "obfuscator.io style variable names", "high"),
    "atob_usage": (r"\batob\s*\(", "Base64 decoding (atob)", "low"),
    "document_write": (r"document\.write\s*\(", "Dynamic document writing", "medium"),
}

# Paths inside the package (lower-cased) that hold bundled libraries or minified builds.
LIBRARY_PATHS = re.compile(r"\.min\.js$|node_modules|vendor|lib/|jquery|react|angular|vue|bootstrap")

_SUMMARY_TEXT = {
    "high": (
        "HIGH RISK: {n} file(s) show strong signs of obfuscation. "
        "This may indicate attempts to hide malicious code. Manual review strongly recommended."
    ),
    "medium": (
        "CAUTION: {n} file(s) show suspicious patterns. "
        "While this could be legitimate minification, review is recommended."
    ),
    "low": "No significant obfuscation detected. Code appears to be in readable form.",
    "none": "No JavaScript files found to analyze.",
}


def shannon_entropy(symbols: Iterable[Hashable]) -> float:
    """Bits per symbol: 0 for a constant input, 8 for uniformly random bytes."""
    counts = Counter(symbols)
    total = sum(counts.values())
    if not total:
        return 0.0
    bits = 0.0
    for count in counts.values():
        share = count / total
        bits -= share * math.log2(share)
    return bits


def entropy_band(bits: float) -> str:
    for floor, band in ENTROPY_BANDS:
        if bits >= floor:
            return band
    return "normal"


def find_code_shapes(code: str) -> List[Dict[str, Any]]:
    found = []
    for name, (pattern, label, risk) in CODE_SHAPES.items():
        hits = re.findall(pattern, code)
        if hits:
            found.append(
                {
                    "pattern_name": name,
                    "description": label,
                    "risk": risk,
                    "match_count": len(hits),
                    "sample_match": hits[0][:100],
                }
            )
    return found


def file_risk(band: str, shapes: List[Dict[str, Any]]) -> str:
    """Two high-risk shapes, or high entropy with any shape, is high; one of either is medium."""
    strong = sum(1 for shape in shapes if shape["risk"] == "high")
    if strong >= 2 or (band == "high" and shapes):
        return "high"
    if strong or band in ("medium", "high"):
        return "medium"
    if shapes or band == "low":
        return "low"
    return "normal"


def check_file(path: str) -> Dict[str, Any]:
    name = os.path.basename(path)
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            text = handle.read()
        byte_bits = shannon_entropy(raw)
        band = entropy_band(byte_bits)
        shapes = find_code_shapes(text)
        risk = file_risk(band, shapes)
        return {
            "file_name": name,
            "file_path": path,
            "file_size_bytes": len(raw),
            "entropy": {
                "byte_entropy": round(byte_bits, 2),
                "char_entropy": round(shannon_entropy(text), 2),
                "risk_level": band,
            },
            "obfuscation_patterns": shapes,
            "pattern_count": len(shapes),
            "high_risk_pattern_count": sum(1 for shape in shapes if shape["risk"] == "high"),
            "overall_risk": risk,
            "is_likely_obfuscated": risk in ("medium", "high"),
        }
    except Exception as exc:
        logger.error("Could not check a script: %s", describe(exc))
        return {"file_name": name, "file_path": path, "error": str(exc), "overall_risk": "unknown"}


class EntropyAnalyzer(BaseAnalyzer):
    """Runs check_file over every non-library .js file of an unpacked extension."""

    def __init__(self):
        super().__init__(name="EntropyAnalyzer")

    def analyze(
        self, extension_dir: str, manifest: Optional[Dict] = None, metadata: Optional[Dict] = None
    ) -> Optional[Dict]:
        files: List[Dict[str, Any]] = []
        skipped = 0
        shapes: Dict[str, Dict[str, Any]] = {}
        flagged: List[Dict[str, Any]] = []
        counts = {"high": 0, "medium": 0}

        scripts = list(Path(extension_dir).rglob("*.js"))
        logger.info("Entropy analysis: %d JavaScript files", len(scripts))
        for script in scripts:
            # The script's path inside the package, as the report shows it.
            relative = script.relative_to(extension_dir).as_posix()
            if LIBRARY_PATHS.search(relative.lower()):
                skipped += 1
                continue
            result = check_file(str(script))
            result["file_path"] = relative
            files.append(result)

            risk = result.get("overall_risk", "normal")
            if risk in counts:
                counts[risk] += 1
            if risk == "high":
                flagged.append(
                    {
                        "file": result["file_name"],
                        "entropy": result.get("entropy", {}).get("byte_entropy", 0),
                        "patterns": len(result.get("obfuscation_patterns", [])),
                    }
                )
            for shape in result.get("obfuscation_patterns", []):
                tally = shapes.setdefault(
                    shape["pattern_name"],
                    {
                        "description": shape["description"],
                        "risk": shape["risk"],
                        "total_occurrences": 0,
                        "files_affected": 0,
                    },
                )
                tally["total_occurrences"] += shape["match_count"]
                tally["files_affected"] += 1

        if counts["high"]:
            level, n = "high", counts["high"]
        elif counts["medium"]:
            level, n = "medium", counts["medium"]
        elif files:
            level, n = "low", 0
        else:
            level, n = None, 0

        return {
            "files_analyzed": len(files),
            "files_skipped": skipped,
            "obfuscated_files": counts["high"],
            "suspicious_files": counts["medium"],
            "file_results": files,
            "summary": {
                "overall_risk": level or "normal",
                "obfuscation_detected": level in ("high", "medium"),
                "high_entropy_files": flagged,
                "pattern_summary": shapes,
                "recommendation": _SUMMARY_TEXT[level or "none"].format(n=n),
            },
        }
