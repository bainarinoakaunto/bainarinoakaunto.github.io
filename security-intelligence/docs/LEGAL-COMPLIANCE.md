# Legal and Intellectual Property Notes

Last reviewed: 2026-12-29

## Vulnerability information sources

The vulnerability dashboard retrieves public CVE records from the NVD CVE API 2.0 and the Known Exploited Vulnerabilities (KEV) catalog published by CISA.

- NVD API documentation: https://nvd.nist.gov/developers/vulnerabilities
- NVD terms and policies: https://nvd.nist.gov/general
- CISA KEV Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- CISA website policies: https://www.cisa.gov/about/website-policies

The dashboard stores a limited working set of CVE metadata and links users to the original NVD record. It does not reproduce vendor advisories in full. API access is subject to the source providers' terms, rate limits, availability, and attribution requirements. The current implementation requests CVEs updated during the previous 30 days and limits pagination; it is not a complete archive of all CVEs. CISA KEV is used as a reference list of vulnerabilities known to have been exploited; it is not evidence that a particular user's system has been compromised.

The OS/product classification is a simple local heuristic based on public descriptions and CPE strings. It may be incomplete or inaccurate. Severity and CVSS values are displayed as supplied by NVD and should be checked against the original record and vendor advisory.

## Data used by the Japan dashboard

The dashboard uses the annual suspicious-access figures in Figure 13 of the National Police Agency's *2025 Cyber Threat Situation Report*. The values are independently redrawn as a chart; the original report's chart artwork is not copied.

Source: https://www.npa.go.jp/publications/statistics/cybersecurity/data/R7/R07_cyber_jousei.pdf

The NPA website states that its content is generally reusable under the Public Data License 1.0 (PDL1.0), subject to source attribution, an indication of edits, and third-party rights. The dashboard identifies the source and says that BAINARI independently graphed the published values.

Terms: https://www.npa.go.jp/rules/

## NICTER materials

The NICTER observation-report page asks users to contact NICT in advance when using the reports. To avoid relying on that material without prior contact, this project does not reproduce NICTER report charts, text, or numerical series. It also does not use the NICTER system, software, UI, diagrams, or source code.

Terms: https://csl.nict.go.jp/nicter-report.html

## Patent and other intellectual-property review

This project is an independently implemented public-information dashboard. It does not claim to be patent-free or to have completed a freedom-to-operate (FTO) review. No conclusion is made that no patent or pending application could apply. A definitive assessment requires claim-by-claim review by a qualified patent professional, including relevant jurisdictions and application status. A repository-level review is not a legal opinion.

J-PlatPat is provided for manual patent information searching. Its usage guidance prohibits robot access and mass automated collection, so this project does not automatically crawl J-PlatPat.

J-PlatPat guidance: https://www.inpit.go.jp/j-platpat_info/guide/j-platpat_notice.html

## General safeguards

- Do not use third-party logos, brand marks, screenshots, diagrams, or code without permission.
- Link to source records and documents rather than mirroring complete reports or advisories.
- Respect API terms, rate limits, attribution, and license conditions for every data provider.
- Do not imply endorsement, sponsorship, certification, or official affiliation.
- The dashboard does not scan systems, verify compromise, or perform vulnerability testing.
- The dashboard is informational only; it does not provide legal advice or guarantee data completeness, accuracy, or timeliness.
