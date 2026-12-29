/* API decision projection shared by the popup and classic service worker. */
'use strict';

globalThis.ScanDecision = (() => {
  function record(value) {
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  }

  function text(value) {
    return typeof value === 'string' && value.trim() ? value.trim() : null;
  }

  function texts(value) {
    return Array.isArray(value) ? value.map(text).filter(Boolean) : [];
  }

  function hasOrgAuthority(source) {
    return ['authority', 'final_authority', 'decision_authority'].some((key) => {
      const authority = text(source[key])?.toLowerCase();
      return authority === 'org_block' || authority === 'org_allow_exception';
    });
  }

  function select(verdictValue, authorityValue, reasons) {
    const verdict = text(verdictValue)?.toUpperCase();
    if (!['ALLOW', 'BLOCK', 'NEEDS_REVIEW'].includes(verdict)) return null;
    return { verdict, authority: text(authorityValue), reasons: texts(reasons) };
  }

  const DIMENSIONS = ['security', 'privacy', 'governance'];
  const LEVELS = ['none', 'note', 'concern', 'violation'];
  const COVERAGES = ['complete', 'partial', 'none'];

  /**
   * The served assessments by dimension, or null. The API serves them only
   * when the decision table decided the public verdict; all three must be valid.
   */
  function assessments(raw) {
    if (!Array.isArray(raw.assessments)) return null;
    const out = {};
    for (const a of raw.assessments) {
      const entry = record(a);
      if (!DIMENSIONS.includes(entry.dimension) || !LEVELS.includes(entry.level)
        || !COVERAGES.includes(entry.coverage) || Object.hasOwn(out, entry.dimension)) return null;
      out[entry.dimension] = { level: entry.level, coverage: entry.coverage };
    }
    return DIMENSIONS.every((d) => Object.hasOwn(out, d)) ? out : null;
  }

  function read(payload) {
    const raw = record(payload);
    const summary = record(raw.summary);
    const bundles = [record(raw.governance_bundle), record(summary.governance_bundle)];
    const decisions = bundles.map((bundle) => record(bundle.decision));
    const scoring = [raw, ...bundles, summary].map((source) => record(source.scoring_v2));
    const scoped = [raw, summary, ...decisions, ...scoring].some(hasOrgAuthority);
    const incomplete = decisions.some((source) => source.replay_status === 'incomplete');
    const findingCount = raw.risk_and_signals?.total_findings ?? raw.total_findings;

    let decision = null;
    if (!scoped) {
      decision = decisions
        .map((source) => select(source.final_verdict, source.final_authority, source.final_reasons))
        .find(Boolean)
        ?? [raw, summary].flatMap((source) => [source.final_verdict, source.governance_verdict]
          .map((verdict) => select(verdict, source.final_authority, source.final_reasons))).find(Boolean)
        ?? scoring.map((source) => {
          const reasons = texts(source.decision_reasons);
          return select(source.decision, source.decision_authority, reasons.length ? reasons : source.reasons);
        }).find(Boolean)
        ?? select(raw.decision_v2, raw.decision_authority, raw.decision_reasons_v2);
    }

    const scoringReasons = scoped ? [] : [...new Set(scoring.flatMap((source) => [
      ...texts(source.coverage_review_reasons),
      ...(source.coverage_cap_applied === true ? [text(source.coverage_cap_reason)] : []),
      ...(source.insufficient_data === true ? [text(source.insufficient_data_reason)] : []),
    ].filter(Boolean)))];
    const sastReports = [raw.sast_results, ...bundles.map((bundle) => bundle.signal_pack?.sast)].filter(Boolean);
    const sastRan = sastReports.some((sast) => Number(sast.files_scanned ?? sast.filesScanned) > 0
      || Object.keys(record(sast.sast_findings ?? sast.sastFindings)).length > 0)
      && !sastReports.some((sast) => sast.scan_error);
    let level = 'partial';
    if (!scoped && [raw, summary, ...decisions, ...scoring].some((source) => source.insufficient_data === true)) {
      level = 'limited';
    } else if (!scoped && !incomplete && !scoringReasons.length && sastRan
      && !scoring.some((source) => source.coverage_cap_applied === true)) {
      level = 'full';
    }

    return {
      decision,
      coverage: { level, reasons: scoringReasons, incomplete: !scoped && incomplete },
      scannedVersion: text(raw.manifest?.version) ?? text(summary.manifest?.version),
      findings: Number.isInteger(findingCount) && findingCount >= 0 ? findingCount : null,
      assessments: !scoped && decision ? assessments(raw) : null,
    };
  }

  function versionCaveat(scannedVersion, installedVersion) {
    if (!installedVersion || scannedVersion === installedVersion) return null;
    return scannedVersion
      ? `Scan for version ${scannedVersion}. Installed version is ${installedVersion}.`
      : `Scanned version unavailable. Installed version is ${installedVersion}.`;
  }

  /** The result is for a version older than the installed one. False when either is unknown. */
  function isOutdated(scannedVersion, installedVersion) {
    if (!scannedVersion || !installedVersion) return false;
    const [scanned, installed] = [scannedVersion, installedVersion].map((v) => v.split('.').map(Number));
    for (let i = 0; i < Math.max(scanned.length, installed.length); i++) {
      if ((scanned[i] || 0) !== (installed[i] || 0)) return (scanned[i] || 0) < (installed[i] || 0);
    }
    return false;
  }

  function hasDecisionProjection(value) {
    return Boolean(value && Object.hasOwn(value, 'decision') && value.coverage);
  }

  // Reuse only projections made under the current evidence model.
  const storageRevision = '3';

  return { read, versionCaveat, isOutdated, hasDecisionProjection, storageRevision };
})();
