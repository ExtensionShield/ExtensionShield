"""What the code does with each bundled rule, worked out from the code itself.

The rule register (docs/rules/register.yaml) lists every reader of a rule: the
gate lists that name it, the signals and word searches its text sets off, its
report label, the tests that name it, and the claim it reaches in each area. The
functions here build the same lists by reading the rule files and by running the
gates and the decision table on one finding of the rule. ADR 0008, §2.9 and §2.17.
"""

import re
from functools import lru_cache
from pathlib import Path

import yaml

from extension_shield.core.analyzers import outside_calls
from extension_shield.core import package_notes
from extension_shield.governance import protected_services as ps
from extension_shield.governance.signal_extractor import NAMED_SIGNAL_RULES
from extension_shield.governance.signal_pack import (
    PermissionsSignalPack,
    SastFindingNormalized,
    SastSignalPack,
    SignalPack,
    WebstoreStatsSignalPack,
)
from extension_shield.scoring import decision_table as dt
from extension_shield.scoring import gates
from tests.scoring.decide_pack import decide_pack

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "extension_shield"
RULE_FILES = {
    "code": SRC / "config" / "custom_semgrep_rules.yaml",
    "flow": SRC / "config" / "flow_semgrep_rules.yaml",
}
# The data-flow rules on trial. Their matches are noted and are no findings.
TRIAL_RULE_FILE = SRC / "config" / "trial_flow_semgrep_rules.yaml"
TRIAL_FLOW_RULES = {
    rule["id"]: rule for rule in yaml.safe_load(TRIAL_RULE_FILE.read_text(encoding="utf-8"))["rules"]
}
# Every rule on trial: the notes of the manifest step, and the data-flow rules on trial.
TRIAL_RULES = (*package_notes.TRIAL_RULES, *TRIAL_FLOW_RULES)
RULEPACKS = SRC / "governance" / "rulepacks"
REPORT_LABELS = ROOT / "web" / "src" / "report" / "model" / "normalizeScanResult.ts"
REGISTER = ROOT / "docs" / "rules" / "register.yaml"
EXCEPTIONS = ROOT / "docs" / "rules" / "exceptions.yaml"

# A decision-table level, in the words of ADR 0008.
RESULT = {"none": "none", "note": "note", "concern": "review", "violation": "block"}
RESULTS = ("none", "note", "review", "block")

# The gates' behavior lists, by the name the register uses.
GATE_LISTS = {
    "common_capability": gates._PM_BENIGN_COMPATIBLE,
    "secret_read": gates._PM_SECRET_READ,
    "key_capture": gates._PM_KEY_CAPTURE,
    "exfil": gates._PM_EXFIL,
    "not_a_send": gates._PM_NOT_A_SEND,
    "remote_code": gates._PM_REMOTE_CODE,
    "decoded_code": gates._PM_DECODED_CODE,
    "standalone_dangerous": gates._PM_STANDALONE_DANGEROUS,
    "credentialed_send": gates._PM_CREDENTIALED_SEND,
    "suspicious_external": gates._PM_SUSPICIOUS_EXTERNAL,
    "high_blocking": gates.HIGH_BLOCKING_SAST_BEHAVIORS,
    "one_script_critical": gates.ONE_SCRIPT_CRITICAL_RULES,
    "flow_to_network": gates._FLOW_TO_NETWORK,
    "flow_to_extension": frozenset({gates._FLOW_TO_EXTENSION}),
}

CONTENT_AND_BACKGROUND = {
    "manifest_version": 3,
    "name": "Tool",
    "content_scripts": [{"matches": ["https://site.example/*"], "js": ["content.js"]}],
    "background": {"service_worker": "background.js"},
}


@lru_cache(maxsize=None)
def code_rules():
    """Every bundled rule for code by id, with the file it is in, or "text" for the text check."""
    found = {outside_calls.RULE["id"]: {
        **outside_calls.RULE, "pattern": outside_calls._CALL.pattern, "file": "text",
    }}
    for kind, path in RULE_FILES.items():
        for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]:
            found[rule["id"]] = {**rule, "file": kind}
    return found


@lru_cache(maxsize=None)
def rulepack_rules():
    """Every rulepack rule by id."""
    return {
        rule["rule_id"]: rule
        for path in sorted(RULEPACKS.glob("*.yaml"))
        for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]
    }


def suffix(rule_id):
    return rule_id.rsplit(".", 1)[-1]


def finding(rule_id, *, path="content.js", line=3, code="one.real('code line')", span=None):
    """One normalized finding of a bundled rule, with the rule's own text."""
    rule = code_rules()[rule_id]
    return SastFindingNormalized(
        check_id=rule_id,
        file_path=path,
        line_number=line,
        severity=rule["severity"],
        message=" ".join(rule["message"].split()),
        category=(rule.get("metadata") or {}).get("category"),
        code_snippet=code,
        spans=[span] if span else None,
    )


def pack_of(findings=(), flows=(), files=2, **parts):
    """A signal pack of these findings, as if `files` script files were scanned."""
    counts = {}
    for item in findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    pack = SignalPack(
        scan_id="rules",
        sast=SastSignalPack(
            deduped_findings=list(findings),
            counts_by_severity=counts,
            files_scanned=files,
            confidence=min(1.0, 0.5 + files * 0.1),
        ),
        **parts,
    )
    if flows:
        pack.sast.flow_findings = list(flows)
    return pack


def _probe(rule_id):
    if code_rules()[rule_id]["file"] != "flow":
        return pack_of([finding(rule_id)])
    # A relayed flow counts only when the background script makes a send.
    send = finding("banking.third_party.external_api_calls", path="background.js")
    relayed = suffix(rule_id) == gates._FLOW_TO_EXTENSION
    return pack_of([send] if relayed else [], flows=[finding(rule_id)])


def claims(rule_id):
    """The claims one finding of the rule supports, as {area: {claim: result}}."""
    decided = decide_pack(_probe(rule_id), CONTENT_AND_BACKGROUND)
    out = {}
    for item in decided.findings:
        if rule_id not in _items(decided, item):
            continue
        level = RESULT[dt.decided_level(item.claim_id, item.basis)]
        out.setdefault(item.dimension, {})[item.claim_id] = level
    return {area: dict(sorted(found.items())) for area, found in sorted(out.items())}


def _items(decided, item):
    """The rule ids behind a finding: the gate conditions that feed its claim."""
    names = set()
    for gate in decided.gates:
        for code, ids in gate.conditions.items():
            source = dt.POLICY["sources"].get(f"{gate.gate_id}.{code}")
            if source and source[0] == item.claim_id:
                names.update(ids)
            derived = (dt.POLICY["claims"].get(item.claim_id) or {}).get("derive")
            if derived and derived["established_by"] == f"{gate.gate_id}.{code}":
                names.update(ids)
    if item.claim_id.startswith("unclassified_code_finding."):
        names.update(code_rules())
    return names


def strongest_today(rule_id):
    """The strongest result one match of a code rule gives today, by itself."""
    found = [level for area in claims(rule_id).values() for level in area.values()]
    return max(found or ["none"], key=RESULTS.index)


def text_words(text, severity):
    """The word searches that a finding's text sets off: its id, message or code line."""
    hits = []
    for name in ("screenshot", "xhr", "credential", "exfil", "sabotage"):
        if any(rx.search(text) for rx in getattr(ps, f"_{name.upper()}_RX")):
            hits.append(f"protected_{name}")
    if any(word in text.lower() for word in ps.IDENTITY_KEYWORDS):
        hits.append("protected_identity")
    if severity in ("CRITICAL", "HIGH", "ERROR"):
        hits += [
            f"restricted_{perm}"
            for perm, patterns in sorted(gates.RESTRICTED_PERM_EVIDENCE_PATTERNS.items())
            if any(p.search(text) for p in patterns)
        ]
    travel = gates.GateConfig().travel_docs_automation_code_patterns
    if any(re.search(p, text, re.IGNORECASE) for p in travel):
        hits.append("protected_automation")
    return hits


def _words(rule_id):
    item = finding(rule_id, code=None)
    hits = []
    sast = SastSignalPack(deduped_findings=[item])
    exposure = gates.HardGates().evaluate_sensitive_exfil(
        PermissionsSignalPack(api_permissions=["history"]),
        sast,
        WebstoreStatsSignalPack(has_privacy_policy=False),
    )
    if rule_id in exposure.conditions.get("network_code", []):
        hits.append("exposure_network")
    return hits + text_words(f"{item.check_id} {item.message}", item.severity)


@lru_cache(maxsize=None)
def report_labels():
    """The rule names the web report has its own words for."""
    text = REPORT_LABELS.read_text(encoding="utf-8")
    titles = re.search(r"SAST_BEHAVIOR_TITLE[^{]*\{(.*?)\n\};", text, re.S).group(1)
    pattern_only = re.search(r"PATTERN_ONLY_EXFIL = new Set\(\[(.*?)\]\)", text, re.S).group(1)
    return {
        "title": frozenset(re.findall(r"^\s*(\w+):", titles, re.M)),
        "pattern_only": frozenset(re.findall(r"'(\w+)'", pattern_only)),
    }


@lru_cache(maxsize=None)
def test_texts():
    here = Path(__file__).resolve().parent
    files = [p for p in (ROOT / "tests").rglob("*.py") if here not in p.parents]
    files += sorted((ROOT / "web" / "tests").glob("*.ts"))
    return {str(p.relative_to(ROOT)): p.read_text(encoding="utf-8") for p in sorted(files)}


def tests_naming(rule_id):
    """Test files outside tests/rules that name the rule by its full id."""
    named = re.compile(r"(?<![\w:])" + re.escape(rule_id) + r"(?![\w.:])")
    return [path for path, text in test_texts().items() if named.search(text)]


def _signals(rule_id):
    """Signals that rulepack rules read and that this rule's id and message set."""
    from tests.rules.crafted_scan import analyzer_output, raw_finding, scan

    read = set().union(
        *(re.findall(r'type="(\w+)"', r["condition"]) for r in rulepack_rules().values())
    )
    return sorted(scan(javascript=analyzer_output([raw_finding(rule_id)])).signals & read)


def readers(rule_id):
    """Everything outside the rule files that names or matches the rule."""
    if rule_id in code_rules():
        name = suffix(rule_id)
        flow = code_rules()[rule_id]["file"] == "flow"
        found = {
            "gate_lists": [key for key, names in GATE_LISTS.items() if name in names],
            # A flow finding reaches the purpose gate only.
            "signals": [] if flow else _signals(rule_id),
            "named_signals": [key for key, rules in NAMED_SIGNAL_RULES.items() if rule_id in rules],
            "words": [] if flow else _words(rule_id),
            "labels": [key for key, names in report_labels().items() if name in names],
            "tests": tests_naming(rule_id),
        }
    elif rule_id in TRIAL_RULES:
        found = {"tests": tests_naming(rule_id)}
    else:
        condition = rulepack_rules()[rule_id]["condition"]
        found = {
            "signals": sorted(set(re.findall(r'signals contains type="(\w+)"', condition))),
            "tests": tests_naming(rule_id),
        }
    return {key: value for key, value in found.items() if value}


def rulepack_claim(rule_id):
    """The claim a rulepack rule reaches when it matches, and its result."""
    rule = rulepack_rules()[rule_id]
    if rule.get("advisory"):
        rule_class = "advisory"
    else:
        rule_class = "block" if rule["verdict"] == "BLOCK" else "review"
    claim = f"rulepack.{rule_class}:{rule_id}"
    area = dt.claim_entry(claim)["dimension"]
    return {area: {claim: RESULT[dt.decided_level(claim, "declared")]}}


def condition_claims(conditions):
    """The claims these gate conditions feed or establish, as {area: {claim: result}}."""
    out = {}
    policy = dt.POLICY
    for name in conditions:
        source = policy["sources"].get(name)
        if source:
            claim, method, _ = source
            level = dt.decided_level(claim, dt.METHOD_BASIS[method])
            out.setdefault(policy["claims"][claim]["dimension"], {})[claim] = RESULT[level]
        for claim, entry in policy["claims"].items():
            derived = entry.get("derive")
            if derived and derived["established_by"] == name:
                inputs = derived["requires"] + derived["any_of"]
                methods = [s[1] for s in policy["sources"].values() if s[0] in inputs]
                bases = [dt.METHOD_BASIS[m] for m in methods]
                strongest = max(bases, key=dt.BASES.index)
                level = dt.decided_level(claim, strongest)
                out.setdefault(entry["dimension"], {})[claim] = RESULT[level]
    return {area: dict(sorted(found.items())) for area, found in sorted(out.items())}


def all_conditions():
    """Every gate condition the live policy reads."""
    derived = (e["derive"]["established_by"] for e in dt.POLICY["claims"].values() if "derive" in e)
    return set(dt.POLICY["sources"]) | set(derived)


def load_register():
    return yaml.safe_load(REGISTER.read_text(encoding="utf-8"))


def load_exceptions():
    return yaml.safe_load(EXCEPTIONS.read_text(encoding="utf-8"))
