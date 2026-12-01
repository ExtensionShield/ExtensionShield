export const freeExtensionScannerContent = {
  title: "Free Chrome Extension Scanner — Check Any Extension | ExtensionShield",
  description:
    "Free Chrome extension scanner. Paste a Web Store URL to check permissions, privacy risks, malware signals, and a 0–100 risk score before you install. No signup. Open-source.",
  pathname: "/free-extension-scanner",
  keywords:
    "free extension scanner, free chrome extension scanner, extension scanner, chrome extension scanner, scan chrome extension",
  h1: "Free Chrome Extension Scanner",
  intro: [
    "A free extension scanner lets you check what a browser extension can access — and whether it shows risky behavior — before you install it. Paste a Chrome Web Store URL and ExtensionShield returns a risk report in under a minute. No account, no download.",
    "Most users judge an extension by its star rating. Ratings measure sentiment, not code. This scanner looks at the things ratings miss: requested permissions, host access, external network calls, obfuscation, known-threat signals, and how well the extension's access matches its stated purpose.",
    "The scan is free for any public Chrome Web Store extension. Developers can inspect CRX or ZIP files in the browser or use the CLI to scan a local build.",
  ],
  heroCtas: [
    { label: "Scan an extension free", to: "/scan" },
    { label: "Is this extension safe?", to: "/is-this-chrome-extension-safe" },
    { label: "Inspect a CRX or ZIP", to: "/scan/upload" },
  ],
  schema: [
    {
      "@context": "https://schema.org",
      "@type": "SoftwareApplication",
      name: "ExtensionShield Free Chrome Extension Scanner",
      applicationCategory: "SecurityApplication",
      operatingSystem: "Web",
      offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
      description:
        "Free scanner for Chrome Web Store extensions: permissions, privacy risks, malware signals, and a 0–100 risk score before you install.",
      url: "https://extensionshield.com/free-extension-scanner",
    },
    {
      "@context": "https://schema.org",
      "@type": "FAQPage",
      mainEntity: [
        {
          "@type": "Question",
          name: "Is the extension scanner really free?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "Yes. Scanning a public Chrome Web Store extension by URL is free and needs no account. The browser archive inspector is also free and opens local files after sign-in.",
          },
        },
        {
          "@type": "Question",
          name: "What does a free extension scan check?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "It reviews requested permissions and host access, external network destinations, code indicators such as obfuscation, known-threat signals, and whether the extension's access matches its stated purpose, then summarizes them as a risk score.",
          },
        },
        {
          "@type": "Question",
          name: "Can a free scanner guarantee an extension is safe?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "No tool can prove an extension is completely safe. Extension behavior can change with updates and can depend on server-side configuration. A scanner reduces risk by surfacing evidence so you can make an informed decision.",
          },
        },
        {
          "@type": "Question",
          name: "Do I need to install anything to scan an extension?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "No. Paste the Chrome Web Store URL and you get a report in the browser. An optional ExtensionShield extension is available for one-click checks of what you already have installed.",
          },
        },
      ],
    },
    {
      "@context": "https://schema.org",
      "@type": "BreadcrumbList",
      itemListElement: [
        { "@type": "ListItem", position: 1, name: "Home", item: "https://extensionshield.com/" },
        {
          "@type": "ListItem",
          position: 2,
          name: "Free Chrome Extension Scanner",
          item: "https://extensionshield.com/free-extension-scanner",
        },
      ],
    },
  ],
  sections: [
    {
      heading: "What a free extension scanner does",
      paragraphs: [
        "An extension scanner inspects the parts of an extension a Chrome Web Store listing does not explain. The listing shows a name, screenshots, a rating, and a short permission warning. It does not show which external servers the extension contacts, whether its code is obfuscated, how its permissions combine, or whether its access is larger than its feature needs.",
        "ExtensionShield turns that hidden surface into a readable report. It separates Security (code and malware signals), Privacy (data and host access), and Governance (publisher, disclosure, and policy fit) so you can see why an extension looks low risk, needs review, or should be avoided.",
        "The goal is not a single safe-or-unsafe verdict. It is evidence you can act on: install, skip, or look for a narrower alternative.",
      ],
      cta: { label: "Run a free scan", to: "/scan" },
    },
    {
      heading: "Why ratings and install counts are not enough",
      paragraphs: [
        "A five-star extension can still request access to every site you visit. A popular extension can be acquired by a new owner, or compromised through a phished developer account, and then ship a malicious update to users who already trust it. This is not hypothetical: in December 2024, attackers phished extension developers and pushed malicious updates to dozens of legitimate Chrome extensions, affecting millions of users.",
        "Star ratings measure whether people like the feature. They do not measure what the code does with its access. That gap is exactly what a scanner fills.",
      ],
      bullets: [
        "Ratings reflect sentiment, not code behavior.",
        "Install count reflects popularity, not safety.",
        "Permissions can expand in an automatic update.",
        "Ownership of a trusted extension can change quietly.",
        "A short permission prompt hides the full risk model.",
      ],
    },
    {
      heading: "How to scan an extension (free, no signup)",
      paragraphs: [
        "Open the Chrome Web Store page for the extension and copy its URL. Paste it into the scanner. ExtensionShield resolves the extension, analyzes its manifest, permissions, code indicators, and network signals, and returns a risk report with linked evidence.",
        "If you are a developer, the archive inspector lets you review a build’s files in your browser. Use the ExtensionShield CLI to scan a local CRX or ZIP before release.",
      ],
      bullets: [
        "Copy the Chrome Web Store URL of the extension.",
        "Paste it into the scanner and run the scan.",
        "Review the Security, Privacy, and Governance findings.",
        "Decide: install, skip, or find a narrower alternative.",
      ],
      cta: { label: "Scan a Chrome extension now", to: "/scan" },
    },
    {
      heading: "What the free scanner cannot promise",
      paragraphs: [
        "Honesty is part of the trust model. No scanner can guarantee an extension is malware-free or that it will stay safe. Some extension behavior only appears after login, after a user action, or after a remote configuration change that the static listing never reveals.",
        "ExtensionShield is designed to reduce risk and make the evidence explainable, not to claim certainty it cannot support. When the evidence is incomplete, the report says so. That is more useful than a false guarantee.",
      ],
    },
    {
      heading: "Web Store scans and local builds",
      paragraphs: [
        "The web scanner checks a published Chrome Web Store extension. The CLI analyzes a local archive before publication. Both provide Security, Privacy, and Governance evidence for review.",
        "Security teams can use the resulting reports to document an allow, block, monitor, or fix decision.",
      ],
      cta: { label: "See how the risk score works", to: "/extension-risk-score" },
    },
  ],
  internalLinks: [
    { label: "Scan an extension", to: "/scan" },
    { label: "Is this Chrome extension safe?", to: "/is-this-chrome-extension-safe" },
    { label: "Chrome extension permissions", to: "/chrome-extension-permissions" },
    { label: "Extension risk score explained", to: "/extension-risk-score" },
    { label: "Free Chrome extension scanner", to: "/free-extension-scanner" },
    { label: "Extension security guides", to: "/guides" },
  ],
};
