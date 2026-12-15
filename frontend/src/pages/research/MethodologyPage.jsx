import React from "react";
import { Link } from "react-router-dom";
import SEOHead from "../../components/SEOHead";
import "./MethodologyPage.scss";

const CANONICAL_DOMAIN = "https://extensionshield.com";

const breadcrumbSchema = {
  "@context": "https://schema.org",
  "@type": "BreadcrumbList",
  "itemListElement": [
    { "@type": "ListItem", "position": 1, "name": "Home", "item": `${CANONICAL_DOMAIN}/` },
    { "@type": "ListItem", "position": 2, "name": "Research", "item": `${CANONICAL_DOMAIN}/research` },
    { "@type": "ListItem", "position": 3, "name": "Methodology", "item": `${CANONICAL_DOMAIN}/research/methodology` }
  ]
};

const MethodologyPage = () => {

  return (
    <>
      <SEOHead
        title="Chrome Extension Security Analysis Methodology | ExtensionShield"
        description="How ExtensionShield decides ALLOW, NEEDS REVIEW or BLOCK: findings graded by evidence in three dimensions, a six-row decision table, the code coverage an ALLOW requires, and what static analysis of a packaged build cannot establish."
        pathname="/research/methodology"
        schema={[breadcrumbSchema]}
      />

      <div className="methodology-page">
        <div className="methodology-content">
          {/* Breadcrumb */}
          <nav className="breadcrumb">
            <Link to="/research">Research</Link>
            <span>/</span>
            <span>Methodology</span>
          </nav>

          <header className="methodology-header">
            <h1>How We Analyze Extensions</h1>
            <p className="subtitle">
              Findings from three analysis layers are graded by their evidence, and a fixed decision
              table turns them into a verdict. Every input is read from the packaged build and its
              store listing — the extension is never executed.
            </p>
          </header>

          {/* Worked example: the decision path, end result first */}
          <section className="aggregate-card methodology-example" aria-labelledby="methodology-example-title">
            <div className="aggregate-header">
              <h2 id="methodology-example-title">One verdict, step by step</h2>
              <p>A synthetic extension whose code analysis did not run</p>
            </div>
            <ol className="methodology-steps">
              <li>
                <strong>Evidence.</strong> The manifest and the store listing were read. Code
                analysis did not run, so no JavaScript file in the package was analyzed.
              </li>
              <li>
                <strong>Findings.</strong> Nothing in the manifest or the listing reaches
                concern or violation in any dimension.
              </li>
              <li>
                <strong>Assessment.</strong> Security, privacy and governance each have no
                finding above note, but code coverage is incomplete.
              </li>
              <li>
                <strong>Decision.</strong> Row 5 of the table applies: code coverage is not
                complete. The verdict is <strong>NEEDS REVIEW</strong>, and the report names that row.
              </li>
            </ol>
            <p className="methodology-example-note">
              Missing analysis is never read as a clean result: without complete code coverage
              the table cannot allow an extension.{" "}
              <a href="https://github.com/ExtensionShield/ExtensionShield/blob/master/tests/workflow/test_coverage_review_propagation.py">
                Reproduce the example with the workflow test
              </a>.
            </p>
          </section>

          {/* Section Divider */}
          <div className="methodology-divider">
            <h2>How We Get There</h2>
            <p>Three analysis layers, each assessed separately</p>
          </div>

          {/* Three Pipeline Flow */}
          <div className="pipeline-flow">
            {/* Pipeline 1: SAST (Open Source) */}
            <div className="pipeline-card">
              <div className="pipeline-number">01</div>
              <div className="pipeline-content">
                <div className="pipeline-left">
                  <div className="pipeline-icon security">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                      <path d="M9 12l2 2 4-4" />
                    </svg>
                  </div>
                  <div className="pipeline-details">
                    <div className="pipeline-badge-row">
                      <div className="pipeline-badge open-source">
                        <svg viewBox="0 0 16 16" fill="currentColor">
                          <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/>
                        </svg>
                        OPEN SOURCE
                      </div>
                    </div>
                    <h3>Security Analysis</h3>
                    <p>Static application security testing (SAST). Semgrep runs the 36 rules bundled with ExtensionShield, matching code patterns associated with credential capture, command-and-control traffic and obfuscation. A pattern match is an indicator that warrants review, not proof of conduct.</p>

                    <div className="pipeline-features">
                      <div className="feature-tag">Semgrep SAST</div>
                      <div className="feature-tag">36 ExtensionShield Rules</div>
                      <div className="feature-tag">Obfuscation Signals</div>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* Flow Arrow */}
            <div className="flow-arrow">
              <svg viewBox="0 0 24 48" fill="none">
                <path d="M12 0 L12 40 M12 40 L8 36 M12 40 L16 36" stroke="rgba(148, 163, 184, 0.3)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              </svg>
            </div>

            {/* Pipeline 2: Privacy Analysis */}
            <div className="pipeline-card">
              <div className="pipeline-number">02</div>
              <div className="pipeline-content">
                <div className="pipeline-left">
                  <div className="pipeline-icon privacy">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                      <path d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                      <path d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
                    </svg>
                  </div>
                  <div className="pipeline-details">
                    <h3>Privacy Analysis</h3>
                    <h4 className="tech-credit">Static capability analysis</h4>
                    <p>Deterministic checks of declared permissions, dangerous permission combinations, broad host access, and screen or tab capture capability, all read from the packaged manifest. This layer measures capability, not observed conduct — the extension is never executed.</p>

                    <div className="pipeline-features">
                      <div className="feature-tag">Declared Permissions</div>
                      <div className="feature-tag">Permission Combinations</div>
                      <div className="feature-tag">Host-Access Breadth</div>
                      <div className="feature-tag">Capture Capability</div>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* Flow Arrow */}
            <div className="flow-arrow">
              <svg viewBox="0 0 24 48" fill="none">
                <path d="M12 0 L12 40 M12 40 L8 36 M12 40 L16 36" stroke="rgba(148, 163, 184, 0.3)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              </svg>
            </div>

            {/* Pipeline 3: Governance */}
            <div className="pipeline-card">
              <div className="pipeline-number">03</div>
              <div className="pipeline-content">
                <div className="pipeline-left">
                  <div className="pipeline-icon compliance">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                      <path d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
                      <path d="M9 12l2 2 4-4" />
                    </svg>
                  </div>
                  <div className="pipeline-details">
                    <h3>Governance</h3>
                    <h4 className="tech-credit">Policy &amp; disclosure signals</h4>
                    <p>
                      Terms-of-service alignment, disclosure and privacy-policy consistency, and claimed-versus-actual behavior. The report surfaces evidence so a reader can see whether the extension does what it says it does.
                    </p>

                    <div className="pipeline-features">
                      <div className="feature-tag">ToS Alignment</div>
                      <div className="feature-tag">Disclosure Consistency</div>
                      <div className="feature-tag">Claimed vs Actual Behavior</div>
                      <div className="feature-tag">Permission Audit</div>
                    </div>
                  </div>
                </div>
              </div>
            </div>

          </div>

          {/* How the findings become a decision */}
          <section className="methodology-decision" aria-label="How findings become a decision">
            <h2>From findings to a decision</h2>
            <p>
              Each layer reports findings, for example a critical code pattern, a restricted
              permission, or code that sends data out. Every finding is graded by what supports
              it: a declaration in the manifest or listing, a code pattern, or a data flow
              traced in code. The same finding weighs more with stronger evidence. Each
              dimension &mdash; security, privacy and governance &mdash; then takes the level of
              its strongest finding: <strong>violation</strong>, <strong>concern</strong>,
              {" "}<strong>note</strong> or nothing, together with how much of the package was
              analyzed for it.
            </p>

            <h3>The decision table</h3>
            <p>The first row that applies decides the verdict.</p>
            <ol>
              <li>An organization blocklist entry: <strong>BLOCK</strong>.</li>
              <li>An organization exception: <strong>ALLOW</strong>, marked as an exception.</li>
              <li>Any dimension at violation: <strong>BLOCK</strong>.</li>
              <li>Any dimension at concern: <strong>NEEDS REVIEW</strong>.</li>
              <li>
                Code coverage not complete in any dimension: <strong>NEEDS REVIEW</strong>.
                Complete means every JavaScript and WebAssembly file in the package was analyzed
                by the bundled rules, with no scan error.
              </li>
              <li>Otherwise: <strong>ALLOW</strong>, limited to the checks performed.</li>
            </ol>
            <p>
              Organization rows apply only where the server is authorized to use an
              organization&rsquo;s policy. A store rating, user count or third-party reputation
              never decides a verdict; it can appear in a report as context. ALLOW is
              limited to the checks performed: network behavior and threat-intelligence
              reputation are not assessed.
            </p>

            <h3>Findings that block on their own</h3>
            <p>
              A violation needs code evidence, not a declaration alone, except for the two
              declared capabilities that are blocked by policy. Examples: a high-confidence
              critical code pattern, credential interception, code loaded from outside the
              package, or secrets or keystrokes sent out. Each report lists the deciding
              findings and names the gate or rule behind them.
            </p>

            <h3>What a verdict is not</h3>
            <ul>
              <li>
                <strong>It is not a runtime observation.</strong> ExtensionShield never installs or
                executes the extension. There is no sandbox, no instrumented browser and no traffic
                capture. Every signal comes from the packaged files and the store listing.
              </li>
              <li>
                <strong>It does not detect trackers or personal data.</strong> There is no tracker
                list and no PII detector in the engine. URLs found in code are reported as
                referenced destinations, not as observed connections.
              </li>
              <li>
                <strong>It cannot tell capability from intent.</strong> A password manager and a
                credential stealer can declare identical permissions. A review means
                broad capability or patterns worth a human look — never proven misconduct.
              </li>
              <li>
                <strong>Coverage depends on the saved evidence.</strong> The report identifies when
                some or all of the package's code was not analyzed and manual review is required.
                An older report shows a verdict only when its saved evidence supports deciding it again;
                otherwise it asks for a rescan.
              </li>
              <li>
                <strong>Written summaries are generated separately.</strong> Where a report includes
                LLM-written prose, it explains the result; it never contributes to it. The verdict is
                deterministic and reproducible from the open-source decision code.
              </li>
              <li>
                <strong>It describes one build.</strong> Permissions and code change between
                versions, and a result does not carry forward to the next update.
              </li>
            </ul>
          </section>

          {/* Related reads */}
          <section className="methodology-related" aria-label="Related reads">
            <h3>Related</h3>
            <ul>
              <li><Link to="/scan">Scan an extension</Link> — Paste a Chrome Web Store URL</li>
              <li><Link to="/research/case-studies">Browse case studies</Link> — Real-world analysis</li>
            </ul>
          </section>
        </div>
      </div>
    </>
  );
};

export default MethodologyPage;
