"""
Hard Gates Module

Governance hard gates that can BLOCK or WARN regardless of computed scores.
Gates are evaluated in priority order and provide early decision overrides
for high-confidence threats.

Key Design Principles:
1. Gates bypass score calculation for clear-cut cases
2. Each gate has explicit confidence thresholds
3. Gates return structured results with evidence for explainability
4. Gate results can be combined with layer scores for final decision

Gate Priority Order:
2. CRITICAL_SAST   - High-confidence critical SAST findings → BLOCK
3. TOS_VIOLATION   - Explicit ToS prohibition + matching behavior → BLOCK
4. PURPOSE_MISMATCH - Claims one purpose but has credential capture patterns → WARN/BLOCK
5. SENSITIVE_EXFIL  - Sensitive permissions + network exfil + no disclosure → WARN
"""

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional, Tuple

logger = logging.getLogger(__name__)

from extension_shield.governance.signal_pack import (
    NetworkSignalPack,
    PermissionsSignalPack,
    SastFindingNormalized,
    SastSignalPack,
    SignalPack,
    WebstoreStatsSignalPack,
)


# =============================================================================
# DOMAIN LISTS (COMPLIANCE / SITE TERMS)
# =============================================================================

# Protected visa/travel-doc domains now live in the declarative single source of
# truth: config/protected_services.yaml (loaded by governance/protected_services.py).
# They are re-exported here under the legacy names for backward compatibility so the
# existing TOS gate keeps working unchanged while detection logic migrates to the
# PROTECTED_SERVICE_AUTOMATION rulepack. Edit the YAML, not this file, to tune lists.
from extension_shield.governance.protected_services import (  # noqa: E402
    domains_in,
    PROTECTED_SERVICE_DOMAINS as TRAVEL_DOCS_PROTECTED_DOMAINS,
    ECOSYSTEM_DOMAINS as VISA_SLOT_ECOSYSTEM_DOMAINS,
)


# =============================================================================
# GATE RESULT
# =============================================================================

@dataclass
class GateResult:
    """
    Result from evaluating a single hard gate.
    
    Attributes:
        gate_id: Unique identifier for this gate
        decision: The decision this gate recommends (ALLOW, WARN, BLOCK)
        triggered: Whether this gate was triggered
        confidence: Confidence in this gate's evaluation [0,1]
        reasons: Human-readable reasons for the gate result
        evidence_ids: Evidence supporting this gate result
        details: Additional details for debugging/explainability
        conditions: For a triggered gate, each condition that contributed, with
            the items it rests on (rule ids, permissions, domains). A gate that
            allows carries only the data-flow conditions of PURPOSE_MISMATCH.
            Read by the decision table (ADR 0006).
    """
    gate_id: str
    decision: Literal["ALLOW", "WARN", "BLOCK"]
    triggered: bool
    confidence: float
    reasons: List[str] = field(default_factory=list)
    evidence_ids: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)
    conditions: Dict[str, List[str]] = field(default_factory=dict)

    @property
    def is_blocking(self) -> bool:
        """Whether this gate triggered a BLOCK decision."""
        return self.triggered and self.decision == "BLOCK"
    
    @property
    def is_warning(self) -> bool:
        """Whether this gate triggered a WARN decision."""
        return self.triggered and self.decision == "WARN"


# =============================================================================
# GATE CONFIGURATION
# =============================================================================

@dataclass(frozen=True)
class GateConfig:
    """Configuration thresholds for hard gates."""
    
    # Per Phase 1 fixups: >=5 BLOCK, 1-4 WARN, 0 no gate
    
    # CRITICAL_SAST thresholds
    sast_critical_block_count: int = 1         # >=1 critical finding = BLOCK
    sast_high_block_count: int = 3             # >=3 high findings = BLOCK
    sast_confidence_threshold: float = 0.7     # Minimum confidence for SAST block
    
    # TOS_VIOLATION patterns
    tos_prohibited_permissions: Tuple[str, ...] = (
        "debugger",                  # Often prohibited in enterprise
        "proxy",                     # Can intercept traffic
        "nativeMessaging",           # Can bypass browser sandbox
    )

    # Travel-docs / visa portal compliance patterns
    travel_docs_protected_domains: Tuple[str, ...] = TRAVEL_DOCS_PROTECTED_DOMAINS
    visa_slot_ecosystem_domains: Tuple[str, ...] = VISA_SLOT_ECOSYSTEM_DOMAINS
    travel_docs_automation_code_patterns: Tuple[str, ...] = (
        # Automation / interception patterns
        r"xmlhttprequest\.prototype\.(open|send)\s*=",
        r"\.open\s*=\s*function",
        r"\.send\s*=\s*function",
        r"intercept.*xmlhttprequest",
        # Screenshot capture patterns
        r"html2canvas",
        r"toDataURL\(\s*[\"']image/png[\"']\s*\)",
        r"captureVisibleTab",
        # Credential storage patterns
        r"chrome\.storage\.(local|sync)\.set",
        r"logindetails",
        r"securityquestions",
    )
    
    # PURPOSE_MISMATCH patterns
    credential_capture_patterns: Tuple[str, ...] = (
        r"password",
        r"credential",
        r"login",
        r"keylog",
        r"input\s*value",
        r"form\s*data",
    )
    tracking_patterns: Tuple[str, ...] = (
        r"track",
        r"analytics",
        r"beacon",
        r"pixel",
        r"fingerprint",
    )
    
    # SENSITIVE_EXFIL thresholds
    sensitive_permissions: Tuple[str, ...] = (
        "cookies",
        "webRequest",
        "webRequestBlocking",
        "history",
        "browsingData",
        "clipboardRead",
        "tabs",
    )


# Default configuration
DEFAULT_GATE_CONFIG = GateConfig()


# ============================================================================
# HIGH/ERROR SAST BEHAVIORS THAT BLOCK ON THEIR OWN
# ============================================================================
#
# A HIGH/ERROR finding blocks only when the RULE that produced it detects one of
# these behaviors. The rule is identified by the last segment of its id.
#
# This used to be a keyword search over the finding's id, message, category and
# code snippet. The snippet is the scanned extension's own code, so any finding
# sitting next to a variable called `token`, `session` or `login`, or next to a
# `postMessage` call, blocked. Plain eval / new Function is not listed: bundlers
# emit `new Function("return this")` in most packaged extensions, and eval of
# decoded text is a CRITICAL rule of its own.
HIGH_BLOCKING_SAST_BEHAVIORS = frozenset({
    "submit_intercept",      # hooks form submit and reads the fields
    "password_input_hooks",  # listens on password inputs
})
# `clipboard_hijack` is not listed. The rule matches any clipboard read
# (`navigator.clipboard.readText()`), which password managers and paste buttons
# use. PURPOSE_MISMATCH still blocks it when the evidence is readable or
# corroborated; a bare read lowers the score and is reviewed.

# Critical rules that count in a package with one script too: what they match runs
# code that the package does not show. They go by name, because a saved match keeps
# the severity it had.
ONE_SCRIPT_CRITICAL_RULES = frozenset({
    "decoded_code_execution",  # decodes hidden text and runs it
    "dynamic_script_loading",  # loads a script from another address
})


def is_high_blocking_sast_behavior(check_id: str) -> bool:
    """Whether a HIGH/ERROR finding's rule is one that blocks on its own."""
    return (check_id or "").strip().lower().split(".")[-1] in HIGH_BLOCKING_SAST_BEHAVIORS


# ============================================================================
# RESTRICTED-PERMISSION CAPABILITY EVIDENCE PATTERNS
# ============================================================================
#
# A restricted permission (proxy / nativeMessaging / debugger) only escalates
# from WARN to BLOCK when HIGH/CRITICAL SAST evidence is tied to THAT privileged
# capability — never from unrelated findings. These patterns define what
# "tied to the capability" means per permission.
RESTRICTED_PERM_EVIDENCE_PATTERNS: Dict[str, Tuple[re.Pattern[str], ...]] = {
    "proxy": tuple(
        re.compile(p, re.IGNORECASE)
        for p in (
            r"chrome\.proxy",
            r"\bproxy\b",
            r"pac_?script",
            r"onauthrequired",
            r"webrequestblocking",
            r"intercept.*(traffic|request)|modify\s*(headers|request|response)",
        )
    ),
    "nativeMessaging": tuple(
        re.compile(p, re.IGNORECASE)
        for p in (
            r"native\s*messag",
            r"connectnative",
            r"sendnativemessage",
            r"native\s*host",
        )
    ),
    "debugger": tuple(
        re.compile(p, re.IGNORECASE)
        for p in (
            r"chrome\.debugger",
            r"debugger\s*\.\s*attach",
            r"devtools\s*protocol",
            r"\bcdp\b",
        )
    ),
}


# ============================================================================
# PURPOSE_MISMATCH BEHAVIOR TAXONOMY
# ============================================================================
#
# PURPOSE_MISMATCH must escalate to a hard BLOCK only for CONCRETE dangerous
# behavior, never for scary SAST rule NAMES. We classify each SAST finding by
# the specific behavior it detected — the LAST dotted segment of its rule id
# (e.g. `credential.theft.chrome_identity_api` -> `chrome_identity_api`) — and
# treat benign-compatible detectors as review-only. We NEVER regex-match
# credential/login/password keywords against the rule id, message, or snippet.
#
# Behavior-identifier keys (last segment of the custom Semgrep rule ids in
# config/custom_semgrep_rules.yaml).

# Benign-compatible or ambiguous: legitimate uses exist. Never a hard BLOCK on
# their own — at most REVIEW (chrome.identity, first-party credentialed fetch,
# background messaging, cookie/storage reads, generic API/websocket calls).
_PM_BENIGN_COMPATIBLE = frozenset({
    "chrome_identity_api", "fetch_credentials_include", "chrome_runtime_external",
    "external_api_calls", "document_cookie_access", "chrome_cookies_api",
    "storage_access", "indexeddb_storage", "websocket_connection",
    "generic_channels", "external_address",
})
# Reads secret / credential VALUES from the page. Dangerous only when
# corroborated by an exfiltration behavior (reads secrets AND sends them out).
_PM_SECRET_READ = frozenset({
    "password_extraction", "password_input_hooks", "form_serialization",
    "submit_intercept",
})
# Broad keystroke capture. Dangerous only when corroborated by exfil/storage.
_PM_KEY_CAPTURE = frozenset({"keylogger"})
# Typed keys and passwords. A form is not among them: a request is the ordinary
# way to send one.
_PM_TYPED = _PM_KEY_CAPTURE | (_PM_SECRET_READ - {"form_serialization"})
# Covert / external exfiltration of data.
_PM_EXFIL = frozenset({
    "periodic_beacon", "image_steganography", "base64_encoded_data",
    "override_fetch_xhr",
})
# Encoders and canvas reads. They prepare data but send nothing, so they
# cannot be the "send" half of a read-and-send block.
_PM_NOT_A_SEND = frozenset({
    "base64_encoded_data",   # btoa / atob
    "image_steganography",   # canvas getImageData / toDataURL / toBlob
})
# Remote executable code loading — concrete dangerous on its own.
# `import_scripts` is not here: the only rule with that suffix was the retired
# `test.import_scripts`, which matched importScripts() of packaged files too.
_PM_REMOTE_CODE = frozenset({"dynamic_script_loading"})
# The reason the remote-code class produces, and the retired rule that used to
# reach it. Replay uses both to recognise a saved block that no longer stands.
# Decode-then-run: eval / new Function applied directly to decoded text. The
# code that executes cannot be read in the package, so it is concrete on its own.
_PM_DECODED_CODE = frozenset({"decoded_code_execution"})
PM_DECODED_CODE_REASON = "Decodes hidden text and runs it as code"
PM_REMOTE_CODE_REASON = "Loads and runs code from a remote/external source"
RETIRED_REMOTE_CODE_RULE = "test.import_scripts"


def is_retired_remote_code_rule(check_id: str) -> bool:
    """Whether a finding came from the retired test rule (ids may be path-prefixed)."""
    rule = (check_id or "").strip().lower()
    return rule == RETIRED_REMOTE_CODE_RULE or rule.endswith("." + RETIRED_REMOTE_CODE_RULE)
# Standalone high-confidence malicious behaviors — concrete on their own.
_PM_STANDALONE_DANGEROUS = frozenset({
    "clipboard_hijack",    # crypto-clipper: read clipboard + replace address
    "cookie_exfiltration", # matches any document.cookie read; no send is checked
})
# Credentialed / generic send channels: benign for a first-party or disclosed
# backend (REVIEW on their own), but the exfiltration vector when the extension
# ALSO reads secrets or captures keystrokes. A request with an address and a user
# id counts like the others: saving a page for later sends the same. So does one
# that tries servers in turn, as a client with spare servers does, and one to a
# payment address, as a shop's own checkout sends.
_PM_CREDENTIALED_SEND = frozenset({
    "fetch_credentials_include", "external_api_calls", "websocket_connection",
    "url_and_userid", "fallback_loop", "silent_payment",
})
# Suspicious external destinations (hardcoded DGA-looking / C2-style domains).
_PM_SUSPICIOUS_EXTERNAL = frozenset({"random_domain_pattern"})
# Any network send a background script makes, for a flow that crosses from a
# content script: an exfiltration send (not an encoder or a canvas read), a
# credentialed or generic API call, a WebSocket, a beacon channel, or a call to
# an address on another host.
_PM_ANY_SEND = (
    (_PM_EXFIL - _PM_NOT_A_SEND)
    | _PM_CREDENTIALED_SEND
    | frozenset({"generic_channels", "external_address"})
)
# Data-flow rule matches (config/flow_semgrep_rules.yaml), by their last segment.
_FLOW_TO_NETWORK = frozenset({"sent_to_network", "typed_value_sent"})
_FLOW_TO_EXTENSION = "sent_to_extension"


def _pm_behavior_suffix(check_id: str) -> str:
    """The specific behavior identifier: the last dotted segment of a rule id."""
    return (check_id or "").strip().lower().split(".")[-1]


# Placeholder / non-evidential snippets seen on minified/bundled single-line
# files. These must NOT, on their own, support a high-confidence BLOCK.
_PM_PLACEHOLDER_SNIPPETS = frozenset({
    "", "requires login", "<snippet>", "...", "n/a", "na", "none", "null",
})


def _pm_standalone_high_quality(finding: "SastFindingNormalized", corroborated: bool) -> bool:
    """Whether a standalone-dangerous SAST behavior is backed by high-quality
    evidence strong enough to hard-BLOCK.

    BLOCK is allowed only when EITHER:
      - there is corroborating concrete evidence (a suspicious external
        destination, remote-code loading, or read-secret+exfil), OR
      - the match itself is real file/line evidence: line_number > 1 with a
        non-placeholder code snippet that supports the behavior.

    A line-1 match in a minified/bundled file with a weak/placeholder snippet and
    no corroboration is NOT high-quality -> the gate downgrades to WARN (review),
    so the final result is NEEDS_REVIEW, not BLOCK.
    """
    if corroborated:
        return True
    line = getattr(finding, "line_number", None)
    snippet = (getattr(finding, "code_snippet", None) or "").strip()
    return (
        isinstance(line, int)
        and line > 1
        and bool(snippet)
        and snippet.lower() not in _PM_PLACEHOLDER_SNIPPETS
        and len(snippet) >= 8
    )


def _pm_finding_file(finding: "SastFindingNormalized") -> str:
    return (getattr(finding, "file_path", None) or "").strip()


def _pm_path(path: Any) -> str:
    """A package path as the manifest and the SAST findings can both be compared by."""
    parts = [p for p in str(path or "").replace("\\", "/").split("/") if p and p != "."]
    return "/".join(parts)


def _pm_manifest_scripts(manifest: Dict[str, Any]) -> Tuple[set, set]:
    """The content-script files and the background script files the manifest names."""
    content: set = set()
    for entry in manifest.get("content_scripts") or []:
        if isinstance(entry, dict):
            content.update(_pm_path(js) for js in entry.get("js") or [] if isinstance(js, str))
    background: set = set()
    bg = manifest.get("background")
    if isinstance(bg, dict):
        if isinstance(bg.get("service_worker"), str):
            background.add(_pm_path(bg["service_worker"]))
        background.update(_pm_path(js) for js in bg.get("scripts") or [] if isinstance(js, str))
    content.discard("")
    background.discard("")
    return content, background


def _pm_roles(
    manifest: Dict[str, Any], sast: "SastSignalPack"
) -> Tuple[set, set, set]:
    """The scripts that can run in a visited page, those that run in the background,
    and those whose traced sends do not count.

    The manifest names some of them. The scan records where each script with a
    finding runs, from what loads it (``flow_coverage["roles"]``). One that runs in a
    place the package does not say counts for both. So does a background script: the
    background has no visited page, so code there that reads one is for a page too.
    A saved report without that record is decided by the manifest alone, and the
    traced sends of its background scripts do not count.
    """
    content, background = _pm_manifest_scripts(manifest)
    coverage = getattr(sast, "flow_coverage", None)
    recorded = coverage.get("roles") if isinstance(coverage, dict) else None
    if not isinstance(recorded, dict):
        return content, background, background
    for name, places in recorded.items():
        path = _pm_path(name)
        if set(places) != {"page"}:
            content.add(path)
        if {"background", "unsaid"} & set(places):
            background.add(path)
    return content, background, set()


def _pm_flow_conditions(
    manifest: Dict[str, Any], sast: "SastSignalPack"
) -> Dict[str, List[str]]:
    """Read-then-send flows the data-flow rules traced, as gate conditions.

    ``data_sent``: data read from a cookie, the clipboard or the page, or typed
    into a password field, passed to a network request in one function.
    ``data_relayed``: a script that can run in a visited page passes data read from
    the page in a message to the extension, and a script in the background makes a
    network send.
    Recorded for the decision table only; this gate's decision and reasons are
    unchanged by them.
    """
    flows = list(getattr(sast, "flow_findings", None) or [])
    if not flows:
        return {}
    content, background, left_out = _pm_roles(manifest, sast)
    sent = sorted(
        {
            f.check_id
            for f in flows
            if _pm_behavior_suffix(f.check_id) in _FLOW_TO_NETWORK
            and _pm_path(_pm_finding_file(f)) not in left_out
        }
    )
    background_sends = [
        f
        for f in list(sast.deduped_findings) + flows
        if _pm_path(_pm_finding_file(f)) in background
        and (
            _pm_behavior_suffix(f.check_id) in _PM_ANY_SEND
            or _pm_behavior_suffix(f.check_id) in _FLOW_TO_NETWORK
        )
    ]
    relayed = (
        sorted(
            {
                f.check_id
                for f in flows
                if _pm_behavior_suffix(f.check_id) == _FLOW_TO_EXTENSION
                and _pm_path(_pm_finding_file(f)) in content
            }
        )
        if background_sends
        else []
    )
    out = {}
    if sent:
        out["data_sent"] = sent
    if relayed:
        out["data_relayed"] = relayed
    return out


# How far apart, in characters, a read and a send may be and still count as one
# piece of code. A listener and the request that ships what it captured sit in
# the same function or next to it. A bundle packs a whole extension into one
# file, where a keyboard shortcut and an unrelated request are megabytes apart.
PM_PAIR_WINDOW = 2000


def _pm_spans(finding: "SastFindingNormalized") -> list:
    spans = getattr(finding, "spans", None) or []
    return [s for s in spans if isinstance(s, (list, tuple)) and len(s) == 2]


def _pm_bundle_modules(sast: "SastSignalPack") -> Dict[str, dict]:
    """The module that holds a match in a bundled file, as far as the scan recorded it."""
    coverage = getattr(sast, "flow_coverage", None)
    recorded = coverage.get("bundle_modules") if isinstance(coverage, dict) else None
    if not isinstance(recorded, dict):
        return {}
    return {name: {tuple(match): module for match, module in held} for name, held in recorded.items()}


def _pm_in_two_modules(modules: dict, read: tuple, send: tuple) -> bool:
    """Whether two matches of one file lie in two of its ``modules``, neither inside the other."""
    first, second = modules.get(read), modules.get(send)
    return bool(first and second) and (first[1] <= second[0] or second[1] <= first[0])


def _pm_pairing(
    reads: list, sends: list, bundle_modules: Optional[Dict[str, dict]] = None
) -> Optional[str]:
    """How some read and some send were found close together, if they were.

    They must be in the same file, and within PM_PAIR_WINDOW characters of each
    other: "located". Two modules of one bundled file count as two files. A finding
    with no file or no position recorded cannot be placed, so it counts as possibly
    connected: "unplaced". None when no read and send pair up.
    """
    unplaced = False
    for read in reads:
        for send in sends:
            read_file, send_file = _pm_finding_file(read), _pm_finding_file(send)
            if read_file and send_file and read_file != send_file:
                continue
            read_spans, send_spans = _pm_spans(read), _pm_spans(send)
            if not read_spans or not send_spans:
                unplaced = True
                continue
            for r_start, r_end in read_spans:
                for s_start, s_end in send_spans:
                    gap = max(r_start, s_start) - min(r_end, s_end)
                    if gap <= PM_PAIR_WINDOW:
                        if read_file and send_file:
                            modules = (bundle_modules or {}).get(read_file, {})
                            if _pm_in_two_modules(modules, (r_start, r_end), (s_start, s_end)):
                                continue
                            return "located"
                        # Close together, but in a file that was not recorded.
                        unplaced = True
    return "unplaced" if unplaced else None


# =============================================================================
# HARD GATES CLASS
# =============================================================================

class HardGates:
    """
    Governance hard gates that can BLOCK regardless of score.
    
    Gates are evaluated in priority order. Any triggered BLOCK gate
    short-circuits further evaluation and produces an immediate BLOCK decision.
    
    Gates:
    2. CRITICAL_SAST   - Critical SAST findings → BLOCK
    3. TOS_VIOLATION   - Terms of Service violations → BLOCK
    4. PURPOSE_MISMATCH - Claimed purpose vs actual behavior → WARN/BLOCK
    5. SENSITIVE_EXFIL  - Sensitive data exfiltration risk → WARN
    """
    
    # Gate IDs in priority order
    GATES = [
        "CRITICAL_SAST",
        "TOS_VIOLATION",
        "PURPOSE_MISMATCH",
        "SENSITIVE_EXFIL",
    ]
    
    def __init__(self, config: Optional[GateConfig] = None):
        """
        Initialize HardGates with optional configuration.
        
        Args:
            config: Gate configuration thresholds (uses defaults if None)
        """
        self.config = config or DEFAULT_GATE_CONFIG
        self._credential_patterns = [
            re.compile(p, re.IGNORECASE) 
            for p in self.config.credential_capture_patterns
        ]
        self._tracking_patterns = [
            re.compile(p, re.IGNORECASE)
            for p in self.config.tracking_patterns
        ]
    
    # =========================================================================
    # GATE 2: CRITICAL_SAST
    # =========================================================================
    
    def evaluate_critical_sast(self, sast: SastSignalPack) -> GateResult:
        """
        Evaluate critical SAST findings gate.
        
        Critical/High severity SAST findings in high-confidence patterns
        trigger BLOCK.
        
        Args:
            sast: SAST signal pack
            
        Returns:
            GateResult with BLOCK if critical issues found
        """
        gate_id = "CRITICAL_SAST"
        
        if not sast.deduped_findings:
            return GateResult(
                gate_id=gate_id,
                decision="ALLOW",
                triggered=False,
                confidence=sast.confidence,
                reasons=["No SAST findings"],
                details={"findings_count": 0},
            )
        
        # Count critical and high severity findings
        critical_count = 0
        high_count = 0
        critical_findings: List[SastFindingNormalized] = []
        high_findings: List[SastFindingNormalized] = []
        critical_high_hits = 0
        critical_high_example_ids: List[str] = []
        
        for finding in sast.deduped_findings:
            severity = finding.severity.upper()
            if severity == "CRITICAL":
                critical_count += 1
                critical_findings.append(finding)
            elif severity in ("HIGH", "ERROR"):
                high_count += 1
                high_findings.append(finding)
                
                if is_high_blocking_sast_behavior(finding.check_id):
                    critical_high_hits += 1
                    critical_high_example_ids.append(finding.check_id)

        # Check BLOCK thresholds.
        # A pile of HIGH/ERROR findings does NOT hard-BLOCK on raw count alone —
        # that false-BLOCKs benign extensions that legitimately accumulate several
        # capability-level findings (e.g. internal messaging + IndexedDB + a fetch).
        # HIGH/ERROR findings escalate to BLOCK only when at least one comes from
        # a rule in HIGH_BLOCKING_SAST_BEHAVIORS; otherwise they lower the
        # security score toward NEEDS_REVIEW instead of hard-blocking.
        if sast.confidence < self.config.sast_confidence_threshold:
            # One script: only the rules named above count.
            critical_findings = [
                f for f in critical_findings
                if _pm_behavior_suffix(f.check_id) in ONE_SCRIPT_CRITICAL_RULES
            ]
            critical_count = len(critical_findings)
            critical_high_hits, critical_high_example_ids = 0, []
        should_block = (
            critical_count >= self.config.sast_critical_block_count or
            critical_high_hits >= 1
        )
        
        if should_block:
            # Build evidence
            evidence_ids = []
            reasons = []
            
            if critical_count > 0:
                evidence_ids.extend([
                    f"sast:critical:{f.check_id}" for f in critical_findings[:3]
                ])
                reasons.append(f"Security scan found {critical_count} critical code issue(s)")

            if critical_high_hits >= 1:
                evidence_ids.extend([
                    f"sast:high:{cid}" for cid in critical_high_example_ids[:3]
                ])
                reasons.append(
                    f"Dangerous code pattern found in {critical_high_hits} location(s)"
                )
            
            return GateResult(
                gate_id=gate_id,
                decision="BLOCK",
                triggered=True,
                confidence=sast.confidence,
                reasons=reasons,
                evidence_ids=evidence_ids,
                details={
                    "critical_count": critical_count,
                    "high_count": high_count,
                    "critical_high_hits": critical_high_hits,
                    "critical_findings": [f.check_id for f in critical_findings[:5]],
                    "high_findings": [f.check_id for f in high_findings[:5]],
                    "critical_high_example_ids": critical_high_example_ids[:5],
                },
                conditions={
                    code: sorted(set(ids))
                    for code, ids in (
                        ("critical_match", [f.check_id for f in critical_findings]),
                        ("high_blocking_behavior", critical_high_example_ids),
                    )
                    if ids
                },
            )
        
        return GateResult(
            gate_id=gate_id,
            decision="ALLOW",
            triggered=False,
            confidence=sast.confidence,
            reasons=["No critical SAST issues triggering block"],
            details={
                "critical_count": critical_count,
                "high_count": high_count,
            },
        )
    
    # =========================================================================
    # GATE 3: TOS_VIOLATION
    # =========================================================================
    
    def evaluate_tos_violation(
        self,
        perms: PermissionsSignalPack,
        sast: SastSignalPack,
        network: NetworkSignalPack,
        manifest: Dict[str, Any],
    ) -> GateResult:
        """
        Evaluate Terms of Service violation gate.
        
        Certain permissions or behaviors are explicitly prohibited by
        enterprise policies or Chrome Web Store ToS.
        
        Additionally, some sites (e.g., U.S. visa scheduling / travel-docs portals)
        explicitly prohibit automated access/scraping and unauthorized third-party
        processing. If an extension targets those portals and exhibits automation,
        screenshot capture, credential storage, or third-party endpoint patterns,
        we treat this as a high-confidence governance/compliance failure.
        
        Args:
            perms: Permissions signal pack
            manifest: Manifest data
            
        Returns:
            GateResult with BLOCK if ToS violations detected
        """
        gate_id = "TOS_VIOLATION"
        
        all_permissions = set(perms.api_permissions + perms.host_permissions)
        violations: List[str] = []
        evidence_ids: List[str] = []
        
        # Restricted permissions (proxy / nativeMessaging / debugger) are powerful
        # but NOT inherently malicious: a VPN needs `proxy`, a password manager
        # needs `nativeMessaging`, a devtools helper needs `debugger`. Declaring one
        # is a REVIEW signal, not an automatic block. We only escalate to BLOCK when
        # an aggravating factor shows the capability is wired up dangerously (an
        # any-website message bridge, or code-level evidence). Scoped per audit: do
        # not auto-block a legitimate extension on a permission declaration alone.
        prohibited_present = [
            p for p in self.config.tos_prohibited_permissions if p in all_permissions
        ]

        # Aggravator 1: externally_connectable exposes the extension to any website
        # (a web -> extension -> native/privileged bridge).
        ext_conn = manifest.get("externally_connectable", {})
        ext_conn_wildcard = False
        if isinstance(ext_conn, dict):
            _ec_matches = ext_conn.get("matches", []) or []
            ext_conn_wildcard = "<all_urls>" in _ec_matches or "*://*/*" in _ec_matches

        # Aggravator 2: code-level evidence (SAST) that THIS restricted capability
        # is wired up dangerously. An unrelated HIGH finding (e.g. eval usage in a
        # UI file) must NOT escalate a bare `proxy` declaration to BLOCK — only
        # findings tied to the privileged capability itself count. (Genuinely
        # critical unrelated findings still block via the CRITICAL_SAST gate.)
        def _finding_text(f: Any) -> str:
            return " ".join(
                t for t in (
                    getattr(f, "check_id", "") or "",
                    getattr(f, "message", "") or "",
                    getattr(f, "code_snippet", "") or "",
                ) if t
            )

        high_finding_texts = [
            (getattr(f, "check_id", "") or "", _finding_text(f))
            for f in (getattr(sast, "deduped_findings", None) or [])
            if (getattr(f, "severity", "") or "").upper() in ("CRITICAL", "HIGH", "ERROR")
        ]
        capability_evidence: Dict[str, int] = {}
        capability_rule_ids: List[str] = []
        for perm in prohibited_present:
            patterns = RESTRICTED_PERM_EVIDENCE_PATTERNS.get(perm, ())
            hit_ids = [
                check_id for check_id, text in high_finding_texts
                if any(p.search(text) for p in patterns)
            ]
            if hit_ids:
                capability_evidence[perm] = len(hit_ids)
                capability_rule_ids.extend(hit_ids)
        restricted_perm_aggravated = ext_conn_wildcard or bool(capability_evidence)

        # ---------------------------------------------------------------------
        # Travel-docs / visa portal ToS risk (deterministic, evidence-based)
        #
        # DEPRECATION (backstop): this branch is superseded by the declarative
        # PROTECTED_SERVICE_AUTOMATION rulepack. It is intentionally KEPT as a
        # defensive backstop and will be retired only after that rulepack has
        # proven itself across more fixtures. See docs/adr/0001-scoring-governance-
        # decision-authority.md ("Why the hardcoded TOS gate remains").
        # ---------------------------------------------------------------------

        def _matches_any_domain(patterns: List[str], domains: Tuple[str, ...]) -> List[str]:
            hits: List[str] = []
            for p in patterns:
                if not isinstance(p, str):
                    continue
                hits.extend(domains_in(p, domains))
            return list(dict.fromkeys(hits))

        # Evidence anchor 1: protected portal host permissions / content_script matches
        protected_domain_hits: List[str] = _matches_any_domain(
            perms.host_permissions or [], self.config.travel_docs_protected_domains
        )

        cs_matches: List[str] = []
        for cs in (manifest.get("content_scripts") or []):
            if not isinstance(cs, dict):
                continue
            matches = cs.get("matches") or []
            if isinstance(matches, list):
                cs_matches.extend([m for m in matches if isinstance(m, str)])
        protected_domain_hits = list(
            dict.fromkeys(
                protected_domain_hits
                + _matches_any_domain(cs_matches, self.config.travel_docs_protected_domains)
            )
        )

        # Evidence anchor 2: visa-slot ecosystem endpoints in network domains or externally_connectable
        ext_conn_matches: List[str] = []
        if isinstance(ext_conn, dict):
            m = ext_conn.get("matches") or []
            if isinstance(m, list):
                ext_conn_matches = [x for x in m if isinstance(x, str)]

        network_domains: List[str] = []
        try:
            if network and getattr(network, "enabled", False):
                network_domains = list(getattr(network, "domains", []) or [])
        except Exception:
            logger.debug("Failed to extract network domains for TOS gate", exc_info=True)
            network_domains = []

        network_ecosystem_hits = _matches_any_domain(
            network_domains, self.config.visa_slot_ecosystem_domains
        )
        declared_ecosystem_hits = _matches_any_domain(
            ext_conn_matches, self.config.visa_slot_ecosystem_domains
        )
        visa_ecosystem_hits = list(dict.fromkeys(network_ecosystem_hits + declared_ecosystem_hits))

        # Evidence anchor 3: code patterns in SAST findings (best-effort)
        tos_patterns = [
            re.compile(p, re.IGNORECASE)
            for p in getattr(self.config, "travel_docs_automation_code_patterns", ())
        ]
        all_findings_text: List[str] = []
        for f in (getattr(sast, "deduped_findings", None) or []):
            try:
                all_findings_text.append(
                    f"{getattr(f, 'check_id', '')} {getattr(f, 'message', '')} {getattr(f, 'code_snippet', '')}"
                )
            except Exception:
                logger.debug("Skipping malformed SAST finding in TOS gate")
                continue
        joined = "\n".join(all_findings_text).lower()

        pattern_hits: List[str] = []
        for rx in tos_patterns:
            if rx.search(joined):
                pattern_hits.append(rx.pattern)
        pattern_hits = list(dict.fromkeys(pattern_hits))

        domain_string_hits: List[str] = domains_in(
            joined, self.config.visa_slot_ecosystem_domains
        )
        domain_string_hits = list(dict.fromkeys(domain_string_hits))

        # Capability inference: automation or capture capability
        injection_declared = [
            p for p in ["scripting", "webRequest", "webRequestBlocking", "declarativeNetRequest"]
            if p in (perms.api_permissions or [])
        ] + (["content_scripts"] if manifest.get("content_scripts") else [])
        capture_declared = [
            p for p in ["tabCapture", "desktopCapture"] if p in (perms.api_permissions or [])
        ]
        has_injection_capability = bool(injection_declared)
        has_capture_capability = bool(capture_declared) or any(
            "html2canvas" in ph.lower() for ph in pattern_hits
        )

        if protected_domain_hits and (
            has_injection_capability
            or has_capture_capability
            or visa_ecosystem_hits
            or domain_string_hits
            or pattern_hits
        ):
            violations.append(
                "Accesses visa scheduling sites where automation may violate their terms of service"
            )
            evidence_ids.append("tos:travel_docs:protected_domain_access")

            if has_injection_capability:
                violations.append("Can run scripts on protected government visa sites")
                evidence_ids.append("tos:travel_docs:automation_capability")

            if has_capture_capability:
                violations.append("Can capture screenshots of visa and travel documents")
                evidence_ids.append("tos:travel_docs:screenshot_capture")

            combined_exfil_hits = list(dict.fromkeys(visa_ecosystem_hits + domain_string_hits))
            if combined_exfil_hits:
                violations.append(
                    "Connects to third-party servers alongside government visa sites"
                )
                evidence_ids.append("tos:travel_docs:third_party_processor")
        
        # ---- Scoped decision -------------------------------------------------
        # Travel/visa-portal automation remains a hard, evidence-based BLOCK.
        travel_docs_block = any(e.startswith("tos:travel_docs") for e in evidence_ids)

        decision: Literal["ALLOW", "WARN", "BLOCK"] = "ALLOW"
        reasons: List[str] = list(violations)  # travel-docs reasons, if any

        if prohibited_present:
            perm_list = ", ".join(prohibited_present)
            if restricted_perm_aggravated:
                decision = "BLOCK"
                reasons.append(
                    f"Restricted permission ({perm_list}) combined with a high-risk capability"
                )
                if ext_conn_wildcard:
                    reasons.append(
                        "Any website can connect to this extension (externally_connectable: <all_urls>)"
                    )
                if capability_evidence:
                    evidenced = ", ".join(sorted(capability_evidence))
                    reasons.append(
                        f"Code analysis found high-risk usage tied to: {evidenced}"
                    )
                evidence_ids.extend(f"tos:restricted_perm_blocked:{p}" for p in prohibited_present)
            else:
                decision = "WARN"
                reasons.append(
                    f"Requests restricted permission ({perm_list}); verify it matches the "
                    f"extension's stated purpose before installing"
                )
                evidence_ids.extend(f"tos:restricted_perm_review:{p}" for p in prohibited_present)
        elif ext_conn_wildcard:
            decision = "WARN"
            reasons.append(
                "Any website can connect to this extension (externally_connectable: <all_urls>)"
            )
            evidence_ids.append("tos:ext_connectable_wildcard")

        # Travel-docs automation forces BLOCK regardless of the permission scoping.
        if travel_docs_block:
            decision = "BLOCK"

        conditions: Dict[str, List[str]] = {}
        if prohibited_present:
            conditions["restricted_permission"] = list(prohibited_present)
            if ext_conn_wildcard:
                conditions["privileged_bridge"] = list(prohibited_present)
            if capability_evidence:
                conditions["restricted_capability_code"] = sorted(set(capability_rule_ids))
                conditions["restricted_capability_in_use"] = sorted(capability_evidence)
        if ext_conn_wildcard:
            conditions["open_external_connect"] = ["externally_connectable"]
        if travel_docs_block:
            conditions["protected_service_access"] = list(protected_domain_hits)
            conditions["protected_service_automation"] = list(protected_domain_hits)
            declared = injection_declared + capture_declared + declared_ecosystem_hits
            if declared:
                conditions["protected_service_capability"] = list(dict.fromkeys(declared))
            in_code = pattern_hits + network_ecosystem_hits + domain_string_hits
            if in_code:
                conditions["protected_service_code"] = list(dict.fromkeys(in_code))

        if decision == "ALLOW":
            return GateResult(
                gate_id=gate_id,
                decision="ALLOW",
                triggered=False,
                confidence=0.9,
                reasons=["No ToS violations detected"],
                details={"checked_permissions": list(self.config.tos_prohibited_permissions)},
            )

        return GateResult(
            gate_id=gate_id,
            decision=decision,
            triggered=True,
            # High confidence for a BLOCK (aggravated / evidence-based); moderate
            # for a review-only restricted-permission declaration.
            confidence=0.9 if decision == "BLOCK" else 0.6,
            reasons=reasons or ["Restricted permissions require review"],
            evidence_ids=evidence_ids,
            details={
                "violations": reasons,
                "prohibited_present": prohibited_present,
                "externally_connectable_wildcard": ext_conn_wildcard,
                "aggravated": restricted_perm_aggravated,
                "capability_evidence": capability_evidence,
                "checked_permissions": list(self.config.tos_prohibited_permissions),
                "travel_docs": {
                    "protected_domains_hit": protected_domain_hits[:10],
                    "visa_ecosystem_domains_hit": list(dict.fromkeys(visa_ecosystem_hits + domain_string_hits))[:20],
                    "pattern_hits": pattern_hits[:20],
                    "externally_connectable_matches": ext_conn_matches[:20],
                },
            },
            conditions=conditions,
        )
    
    # =========================================================================
    # GATE 4: PURPOSE_MISMATCH
    # =========================================================================
    
    def evaluate_purpose_mismatch(
        self,
        manifest: Dict[str, Any],
        sast: SastSignalPack,
        perms: PermissionsSignalPack,
    ) -> GateResult:
        """
        Evaluate purpose mismatch gate.
        
        Detects when an extension claims one purpose but contains code patterns
        indicating credential capture, tracking, or other concerning behaviors.
        
        Examples:
        - "Productivity tool" with keylogging patterns → BLOCK
        - "Theme" extension with network + clipboard access → WARN
        
        Args:
            manifest: Manifest data
            sast: SAST signal pack
            perms: Permissions signal pack
            
        Returns:
            GateResult with WARN or BLOCK if mismatch detected
        """
        gate_id = "PURPOSE_MISMATCH"
        
        # Extract claimed purpose from manifest
        name = manifest.get("name", "").lower()
        description = manifest.get("description", "").lower()
        claimed_purpose = f"{name} {description}"
        
        # Categories that shouldn't have credential/tracking capabilities
        benign_categories = [
            "theme", "color", "dark mode", "light mode",
            "font", "beautif", "style", "appearance",
            "bookmark", "new tab", "wallpaper",
        ]
        
        is_benign_claimed = any(cat in claimed_purpose for cat in benign_categories)
        
        # Classify SAST findings by the CONCRETE BEHAVIOR they detected (the
        # specific rule suffix + severity) — never by scary keywords in the rule
        # id/message, and never from placeholder snippets. Benign-compatible
        # detectors (chrome.identity, first-party credentialed fetch, background
        # messaging, cookie/storage reads) are excluded from block evidence.
        secret_read: List[str] = []
        key_capture: List[str] = []
        exfil: List[str] = []
        remote_code: List[str] = []
        decoded_code: List[str] = []
        # Standalone-dangerous findings are collected with their finding object so
        # their evidence quality can be checked before they are allowed to BLOCK.
        standalone_findings: List[tuple] = []
        standalone_dangerous: List[str] = []  # high-quality -> BLOCK
        standalone_weak: List[str] = []       # weak/line-1/placeholder -> REVIEW
        benign_compat: List[str] = []
        credentialed_send: List[str] = []
        suspicious_external: List[str] = []
        # The findings behind each behavior, to tell a read that feeds a send
        # from two unrelated findings in different parts of the extension.
        secret_found: list = []
        key_found: list = []
        exfil_found: list = []
        fallback_send_found: list = []
        # Rule ids behind each behavior, for the decision-table practice model.
        rule_ids: Dict[str, List[str]] = {}

        for finding in sast.deduped_findings:
            suffix = _pm_behavior_suffix(finding.check_id)
            if not suffix:
                continue
            if suffix in _PM_CREDENTIALED_SEND:
                credentialed_send.append(suffix)
                fallback_send_found.append(finding)
            if suffix in _PM_BENIGN_COMPATIBLE:
                benign_compat.append(suffix)
                rule_ids.setdefault("common_capability", []).append(finding.check_id)
                continue
            if suffix in _PM_SUSPICIOUS_EXTERNAL:
                suspicious_external.append(suffix)
                fallback_send_found.append(finding)
                rule_ids.setdefault("unusual_domain", []).append(finding.check_id)
            if suffix in _PM_STANDALONE_DANGEROUS:
                standalone_findings.append((suffix, finding))
            if suffix in (_PM_REMOTE_CODE | _PM_DECODED_CODE):
                rule_ids.setdefault("external_code", []).append(finding.check_id)
            if suffix in _PM_REMOTE_CODE:
                remote_code.append(suffix)
            elif suffix in _PM_DECODED_CODE:
                decoded_code.append(suffix)
            elif suffix in _PM_SECRET_READ:
                secret_read.append(suffix)
                secret_found.append(finding)
            elif suffix in _PM_KEY_CAPTURE:
                key_capture.append(suffix)
                key_found.append(finding)
            elif suffix in _PM_EXFIL:
                exfil.append(suffix)
                exfil_found.append(finding)

        # First-party/disclosed credentialed fetch (or a generic API/websocket
        # send) is benign ALONE — REVIEW, not BLOCK. But when the extension ALSO
        # reads secrets or captures keystrokes, that channel is the exfiltration
        # vector, so it corroborates a credential-theft pattern. A hardcoded
        # suspicious/DGA-looking destination corroborates the same way. We stay
        # conservative: ambiguous cases become REVIEW, never SAFE.
        sends_found = [
            f for f in exfil_found if _pm_behavior_suffix(f.check_id) not in _PM_NOT_A_SEND
        ]
        send_rule_ids = [f.check_id for f in exfil_found]
        modules = _pm_bundle_modules(sast)
        typed_found = [
            f for f in secret_found + key_found if _pm_behavior_suffix(f.check_id) in _PM_TYPED
        ]
        # Close to typed keys or a password read, a request always counts as a send.
        requests_are_sends = (
            not sends_found or _pm_pairing(typed_found, fallback_send_found, modules) == "located"
        )
        if (secret_read or key_capture) and requests_are_sends and (credentialed_send or suspicious_external):
            exfil.extend(sorted(set(credentialed_send + suspicious_external)))
            sends_found.extend(fallback_send_found)
            send_rule_ids.extend(f.check_id for f in fallback_send_found)

        # A read and a send pair up only when found close together in one file,
        # and only when the send is a network call, not an encoder or a canvas read.
        secret_pairing = (
            _pm_pairing(secret_found, sends_found, modules) if secret_read and sends_found else None
        )
        keys_pairing = (
            _pm_pairing(key_found, sends_found, modules) if key_capture and sends_found else None
        )
        secret_sent = secret_pairing is not None
        keys_sent = keys_pairing is not None

        # Evidence-quality guard: a standalone-dangerous behavior may hard-BLOCK
        # only with high-quality evidence — a corroborating concrete signal, or a
        # real file/line match (line > 1, non-placeholder snippet). A line-1
        # minified match with a weak/placeholder snippet and no corroboration is
        # downgraded to WARN so the final result is NEEDS_REVIEW, not BLOCK.
        corroborated_concrete = bool(suspicious_external) or bool(remote_code) or bool(decoded_code) or secret_sent
        for suffix, finding in standalone_findings:
            rule_ids.setdefault("malicious_pattern", []).append(finding.check_id)
            if _pm_standalone_high_quality(finding, corroborated_concrete):
                standalone_dangerous.append(suffix)
                rule_ids.setdefault("malicious_confirmed", []).append(finding.check_id)
            else:
                standalone_weak.append(suffix)

        # Concerning permission combinations on an extension that CLAIMS to be a
        # simple/benign utility (purpose vs capability mismatch).
        has_network = perms.has_broad_host_access or "webRequest" in perms.api_permissions
        has_clipboard = "clipboardRead" in perms.api_permissions
        has_capture = any(p in perms.api_permissions for p in ["tabCapture", "desktopCapture"])

        # ------------------------------------------------------------------
        # BLOCK only for CONCRETE, corroborated dangerous behavior.
        # ------------------------------------------------------------------
        block_reasons: List[str] = []
        if remote_code:
            block_reasons.append(PM_REMOTE_CODE_REASON)
        if decoded_code:
            block_reasons.append(PM_DECODED_CODE_REASON)
        if secret_sent:
            block_reasons.append(
                "Reads secret or credential values and sends data to external servers"
            )
        if keys_sent:
            block_reasons.append("Captures keystrokes and transmits them externally")
        if standalone_dangerous:
            block_reasons.append(
                "High-confidence malicious behavior detected: "
                + ", ".join(sorted(set(standalone_dangerous)))
            )

        # ------------------------------------------------------------------
        # REVIEW (WARN) for concerning-but-benign-compatible or uncorroborated
        # signals, and for benign-purpose-claim vs capability mismatch.
        # Ambiguous cases become REVIEW, never SAFE.
        # ------------------------------------------------------------------
        review_reasons: List[str] = []
        if standalone_weak:
            review_reasons.append(
                "Potential "
                + ", ".join(sorted(set(standalone_weak)))
                + " pattern in minified/bundled code (weak match) — review; not a "
                "confirmed behavior without file/line or destination evidence"
            )
        if secret_read and exfil and not secret_sent:
            review_reasons.append(
                "Reads form/credential values and sends data externally, but not in "
                "the same part of the code — review whether the two are connected"
            )
        if key_capture and exfil and not keys_sent:
            review_reasons.append(
                "Listens for key presses and sends data externally, but not in the "
                "same part of the code — review whether the two are connected"
            )
        if secret_read and not exfil:
            review_reasons.append(
                "Reads form/credential values — review whether it stays local"
            )
        if key_capture and not exfil:
            review_reasons.append(
                "Uses keyboard capture (may be a hotkey/shortcut) — review before use"
            )
        if exfil and not (secret_read or key_capture):
            review_reasons.append("Sends data to external servers — review its destinations")
        if suspicious_external and not block_reasons:
            review_reasons.append(
                "Contacts a hardcoded, unusual-looking domain — review the destination"
            )
        if benign_compat:
            review_reasons.append(
                "Uses sensitive-but-common capabilities (identity/cookies/messaging/network) "
                "— verify they match the stated purpose"
            )
        if is_benign_claimed and has_network and has_clipboard:
            review_reasons.append(
                f"'{name}' presents as simple but can read your clipboard and access the internet"
            )
        if is_benign_claimed and has_capture:
            review_reasons.append(f"'{name}' presents as simple but can capture your screen")

        decision: Literal["ALLOW", "WARN", "BLOCK"] = "ALLOW"
        if block_reasons:
            decision = "BLOCK"
        elif review_reasons:
            decision = "WARN"
        flow_conditions = _pm_flow_conditions(manifest, sast)

        if decision == "ALLOW":
            # A traced flow is recorded even when the gate allows: the decision
            # table reads it, and the gate's own decision does not change.
            return GateResult(
                gate_id=gate_id,
                decision="ALLOW",
                triggered=False,
                confidence=0.8,
                reasons=["No purpose mismatch detected"],
                details={"is_benign_claimed": is_benign_claimed},
                conditions=flow_conditions,
            )

        reasons = block_reasons if decision == "BLOCK" else review_reasons
        rule_ids["secret_read"] = [f.check_id for f in secret_found]
        rule_ids["key_capture"] = [f.check_id for f in key_found]
        rule_ids["network_send"] = send_rule_ids if exfil else []
        for code, pairing, reads in (
            ("secret_sent", secret_pairing, secret_found),
            ("keys_sent", keys_pairing, key_found),
        ):
            if pairing is not None:
                name = code if pairing == "located" else f"{code}_unplaced"
                rule_ids[name] = [f.check_id for f in reads + sends_found]
        # A read and a real send in the package that are not located together: an
        # extension's content script often reads and its background page sends.
        # Recorded for the decision table only; this gate's decision is unchanged.
        for code, present, pairing, reads in (
            ("secret_with_send", secret_read, secret_pairing, secret_found),
            ("keys_with_send", key_capture, keys_pairing, key_found),
        ):
            if present and sends_found and pairing != "located":
                rule_ids[code] = [f.check_id for f in reads + sends_found]
        purpose = []
        if is_benign_claimed and has_network and has_clipboard:
            purpose.append("clipboardRead with network access")
        if is_benign_claimed and has_capture:
            purpose.append("screen capture")
        if purpose:
            rule_ids["purpose_exceeded"] = purpose
        rule_ids.update(flow_conditions)
        conditions = {code: sorted(set(ids)) for code, ids in rule_ids.items() if ids}
        evidence_ids = (
            [f"mismatch:remote_code:{s}" for s in sorted(set(remote_code))]
            + [f"mismatch:decoded_code:{s}" for s in sorted(set(decoded_code))]
            + [f"mismatch:secret_read:{s}" for s in sorted(set(secret_read))]
            + [f"mismatch:key_capture:{s}" for s in sorted(set(key_capture))]
            + [f"mismatch:exfil:{s}" for s in sorted(set(exfil))]
            + [f"mismatch:standalone:{s}" for s in sorted(set(standalone_dangerous))]
            + [f"mismatch:standalone_weak:{s}" for s in sorted(set(standalone_weak))]
        )[:6]
        return GateResult(
            gate_id=gate_id,
            decision=decision,
            triggered=True,
            # High confidence for a corroborated BLOCK; moderate for review-only.
            confidence=0.85 if decision == "BLOCK" else 0.6,
            reasons=reasons[:4],
            evidence_ids=evidence_ids,
            details={
                "claimed_purpose": claimed_purpose[:100],
                "is_benign_claimed": is_benign_claimed,
                "secret_read": sorted(set(secret_read)),
                "key_capture": sorted(set(key_capture)),
                "exfil": sorted(set(exfil)),
                "remote_code": sorted(set(remote_code)),
                "decoded_code": sorted(set(decoded_code)),
                "standalone_dangerous": sorted(set(standalone_dangerous)),
                "benign_compatible": sorted(set(benign_compat)),
                "credentialed_send": sorted(set(credentialed_send)),
                "suspicious_external": sorted(set(suspicious_external)),
                "has_network": has_network,
                "has_clipboard": has_clipboard,
                "has_capture": has_capture,
            },
            conditions=conditions,
        )
    
    # =========================================================================
    # GATE 5: SENSITIVE_EXFIL
    # =========================================================================
    
    def evaluate_sensitive_exfil(
        self,
        perms: PermissionsSignalPack,
        sast: SastSignalPack,
        webstore_stats: WebstoreStatsSignalPack,
    ) -> GateResult:
        """
        Evaluate sensitive data exfiltration risk gate.
        
        Detects the combination of:
        - Sensitive permissions (cookies, webRequest, history, etc.)
        - Network/third-party API patterns in code
        - Missing privacy policy disclosure
        
        This combination suggests potential data exfiltration.
        
        Args:
            perms: Permissions signal pack
            sast: SAST signal pack
            webstore_stats: Webstore stats for privacy policy check
            
        Returns:
            GateResult with WARN if exfiltration risk detected
        """
        gate_id = "SENSITIVE_EXFIL"
        
        # Count sensitive permissions
        all_permissions = set(perms.api_permissions)
        sensitive_found = [
            p for p in self.config.sensitive_permissions
            if p in all_permissions
        ]
        
        has_sensitive = len(sensitive_found) > 0
        has_network = perms.has_broad_host_access or "webRequest" in all_permissions
        has_privacy_policy = webstore_stats.has_privacy_policy
        
        # Check for network/exfil patterns in SAST
        network_patterns = [
            r"fetch", r"xhr", r"ajax", r"http", r"websocket",
            r"sendbeacon", r"external.*api", r"third.?party",
        ]
        network_pattern_compiled = [re.compile(p, re.IGNORECASE) for p in network_patterns]
        
        network_findings: List[str] = []
        for finding in sast.deduped_findings:
            check_lower = finding.check_id.lower()
            msg_lower = finding.message.lower()
            for pattern in network_pattern_compiled:
                if pattern.search(check_lower) or pattern.search(msg_lower):
                    network_findings.append(finding.check_id)
                    break
        
        network_rule_ids = sorted(set(network_findings))
        network_findings = list(set(network_findings))[:5]
        has_network_patterns = len(network_findings) > 0
        
        # Risk assessment
        risk_factors = 0
        reasons: List[str] = []
        
        perm_plain = {
            "cookies": "cookies", "history": "browsing history",
            "tabs": "tab info", "webRequest": "web traffic",
            "clipboardRead": "clipboard",
        }
        if has_sensitive:
            risk_factors += 1
            plain_perms = [perm_plain.get(p, p) for p in sensitive_found[:3]]
            reasons.append(f"Can access your {', '.join(plain_perms)}")
        
        if has_network or has_network_patterns:
            risk_factors += 1
            if has_network:
                reasons.append("Requests permissions that could send data externally")
            if has_network_patterns:
                reasons.append("Code contains patterns that could send data externally")
        
        if has_privacy_policy is False:
            risk_factors += 1
            reasons.append("No privacy policy provided")
        
        # WARN if 2+ risk factors (sensitive + network + no privacy)
        if risk_factors >= 2:
            # This gate is a capability/disclosure warning, not proof of
            # exfiltration. Make that explicit so the finding is not read as a
            # confirmed data-theft behavior.
            reasons.append(
                "Capability warning; not confirmed exfiltration unless source/destination "
                "evidence is shown"
            )
            return GateResult(
                gate_id=gate_id,
                decision="WARN",
                triggered=True,
                confidence=0.7,
                reasons=reasons,
                evidence_ids=[
                    f"exfil:sensitive_perm:{p}" for p in sensitive_found[:3]
                ] + [
                    f"exfil:network:{f}" for f in network_findings[:2]
                ],
                details={
                    "sensitive_permissions": sensitive_found,
                    "has_network_access": has_network,
                    "network_findings": network_findings,
                    "has_privacy_policy": has_privacy_policy,
                    "risk_factors": risk_factors,
                },
                conditions={
                    code: items
                    for code, items in (
                        ("sensitive_permission", list(sensitive_found)),
                        ("network_permission", (["webRequest"] if "webRequest" in all_permissions else []) + (["broad host access"] if perms.has_broad_host_access else [])),
                        ("network_code", network_rule_ids),
                        ("no_privacy_policy", ["privacy policy"] if has_privacy_policy is False else []),
                        ("exposure", [f"{risk_factors} of 3"]),
                    )
                    if items
                },
            )
        
        return GateResult(
            gate_id=gate_id,
            decision="ALLOW",
            triggered=False,
            confidence=0.8,
            reasons=["No significant exfiltration risk"],
            details={
                "sensitive_permissions": sensitive_found,
                "risk_factors": risk_factors,
            },
        )
    
    # =========================================================================
    # MAIN EVALUATION METHODS
    # =========================================================================
    
    def evaluate_all(
        self,
        signal_pack: SignalPack,
        manifest: Optional[Dict[str, Any]] = None,
    ) -> List[GateResult]:
        """
        Evaluate all hard gates against the signal pack.
        
        Gates are evaluated in priority order. All gates are evaluated
        to provide complete visibility, even if an early gate triggers BLOCK.
        
        Args:
            signal_pack: Layer 0 SignalPack with normalized signals
            manifest: Optional manifest data (uses empty dict if None)
            
        Returns:
            List of GateResult in priority order
        """
        manifest = manifest or {}
        
        return [
            self.evaluate_critical_sast(signal_pack.sast),
            self.evaluate_tos_violation(signal_pack.permissions, signal_pack.sast, signal_pack.network, manifest),
            self.evaluate_purpose_mismatch(manifest, signal_pack.sast, signal_pack.permissions),
            self.evaluate_sensitive_exfil(
                signal_pack.permissions,
                signal_pack.sast,
                signal_pack.webstore_stats,
            ),
        ]
    
# =============================================================================
# CONVENIENCE FUNCTIONS
# =============================================================================

def get_hard_gate_summary(gate_results: List[GateResult]) -> Dict[str, Any]:
    """
    Get a summary of gate results for API/UI consumption.
    
    Args:
        gate_results: List of GateResult from evaluate_all()
        
    Returns:
        Dictionary summary of gate results
    """
    triggered = [g for g in gate_results if g.triggered]
    blocking = [g for g in triggered if g.is_blocking]
    warning = [g for g in triggered if g.is_warning]
    
    return {
        "total_gates": len(gate_results),
        "triggered_count": len(triggered),
        "blocking_count": len(blocking),
        "warning_count": len(warning),
        "blocking_gates": [
            {
                "gate_id": g.gate_id,
                "reasons": g.reasons,
                "confidence": g.confidence,
            }
            for g in blocking
        ],
        "warning_gates": [
            {
                "gate_id": g.gate_id,
                "reasons": g.reasons,
                "confidence": g.confidence,
            }
            for g in warning
        ],
        "all_gates": [
            {
                "gate_id": g.gate_id,
                "decision": g.decision,
                "triggered": g.triggered,
                "confidence": g.confidence,
            }
            for g in gate_results
        ],
    }

