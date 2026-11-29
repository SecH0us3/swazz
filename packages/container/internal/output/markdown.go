// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package output

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"time"

	"swazz-engine/internal/classifier"
	"swazz-engine/internal/swagger"
)

// ToMarkdown generates a Markdown report for Swazz.
func ToMarkdown(findings []*classifier.Finding, stats *swagger.RunStats, version string) []byte {
	if version == "" {
		version = "1.0.0"
	}

	var errors, warnings, notes int
	for _, f := range findings {
		switch f.Level {
		case classifier.SeverityError:
			errors++
		case classifier.SeverityWarning:
			warnings++
		case classifier.SeverityNote:
			notes++
		}
	}

	durationSec := int64(0)
	totalRequests := int64(0)
	if stats != nil {
		if stats.StartTime > 0 {
			durationSec = (time.Now().UnixMilli() - stats.StartTime) / 1000
		}
		totalRequests = stats.TotalRequests
	}

	var sb bytes.Buffer

	// Title & Summary
	sb.WriteString(fmt.Sprintf("# 🛡️ Swazz API Fuzzer Report (v%s)\n\n", version))
	sb.WriteString(fmt.Sprintf("**Generated At**: %s\n\n", time.Now().UTC().Format(time.RFC3339)))

	sb.WriteString("## 📊 Executive Summary\n\n")
	sb.WriteString("| Metric | Value |\n")
	sb.WriteString("| --- | --- |\n")
	sb.WriteString(fmt.Sprintf("| Total Requests | %d |\n", totalRequests))
	sb.WriteString(fmt.Sprintf("| Duration | %ds |\n", durationSec))
	sb.WriteString(fmt.Sprintf("| Total Findings | %d |\n", len(findings)))
	sb.WriteString(fmt.Sprintf("| 🔴 Errors | %d |\n", errors))
	sb.WriteString(fmt.Sprintf("| 🟡 Warnings | %d |\n", warnings))
	sb.WriteString(fmt.Sprintf("| 🔵 Notes | %d |\n", notes))
	sb.WriteString("\n")

	if stats != nil && stats.WAFCheck != nil {
		sb.WriteString("## 🛡️ WAF Analysis\n\n")
		if stats.WAFCheck.Detection.Detected {
			sb.WriteString("- **WAF Detected:** Yes\n")
			if stats.WAFCheck.Detection.WAFType != "" {
				sb.WriteString(fmt.Sprintf("- **Vendor:** %s\n", stats.WAFCheck.Detection.WAFType))
			}
			sb.WriteString(fmt.Sprintf("- **Confidence:** %.0f%%\n", math.Min(100, stats.WAFCheck.Detection.Confidence)))
			if len(stats.WAFCheck.Detection.Evidence) > 0 {
				sb.WriteString("- **Evidence:**\n")
				for _, ev := range stats.WAFCheck.Detection.Evidence {
					sb.WriteString(fmt.Sprintf("  - %s\n", ev))
				}
			}
		} else {
			sb.WriteString("- **WAF Detected:** No\n")
		}

		var bypasses []string
		if stats.WAFCheck.BypassOpportunities.HTTPMethodsBypass {
			bypasses = append(bypasses, "HTTP Methods Bypass")
		}
		if stats.WAFCheck.BypassOpportunities.HeaderBypass {
			bypasses = append(bypasses, "Header Bypass")
		}
		if stats.WAFCheck.BypassOpportunities.EncodingBypass {
			bypasses = append(bypasses, "Encoding Bypass")
		}
		if stats.WAFCheck.BypassOpportunities.ParameterPollution {
			bypasses = append(bypasses, "Parameter Pollution")
		}
		if len(bypasses) > 0 {
			sb.WriteString("- **Bypass Opportunities:**\n")
			for _, bp := range bypasses {
				sb.WriteString(fmt.Sprintf("  - %s\n", bp))
			}
		}
		sb.WriteString("\n")
	}

	// Group findings by Endpoint
	groupedByEndpoint := make(map[string][]*classifier.Finding)
	for _, f := range findings {
		groupedByEndpoint[f.Endpoint] = append(groupedByEndpoint[f.Endpoint], f)
	}

	sb.WriteString("## 🔍 Detailed Findings\n\n")
	if len(findings) == 0 {
		sb.WriteString("✅ **No vulnerabilities detected.**\n")
		return sb.Bytes()
	}

	for endpoint, epFindings := range groupedByEndpoint {
		sb.WriteString(fmt.Sprintf("### %s\n\n", endpoint))
		for _, f := range epFindings {
			sb.WriteString(fmt.Sprintf("#### [%s] %s\n", strings.ToUpper(string(f.Level)), f.RuleID))
			sb.WriteString(fmt.Sprintf("- **Path:** `%s`\n", f.ResolvedPath))
			if f.Method != "" {
				sb.WriteString(fmt.Sprintf("- **Method:** `%s`\n", f.Method))
			}
			if len(f.OWASPAPICategory) > 0 {
				sb.WriteString(fmt.Sprintf("- **OWASP API (2023):** %s\n", strings.Join(f.OWASPAPICategory, ", ")))
			}
			if len(f.OWASPCategory) > 0 {
				sb.WriteString(fmt.Sprintf("- **OWASP Category:** %s\n", strings.Join(f.OWASPCategory, ", ")))
			}
			if len(f.CWEIDs) > 0 {
				sb.WriteString(fmt.Sprintf("- **CWE:** %s\n", strings.Join(f.CWEIDs, ", ")))
			}
			if f.Source != "" {
				sb.WriteString(fmt.Sprintf("- **Source:** `%s`\n", f.Source))
			}

			// Format payload and evidence safely
			if payloadPreview := previewString(f.Payload, 200); payloadPreview != "" && payloadPreview != "<nil>" {
				sb.WriteString("- **Sent Payload:**\n")
				sb.WriteString(fmt.Sprintf("  ```json\n  %s\n  ```\n", payloadPreview))
			}

			if f.Error != "" {
				// Attacker-influenced (a target's error text, a callback's User-Agent): escaped.
				label := "Error"
				if f.IsOOBCallback() {
					label = "Evidence"
				}
				sb.WriteString(fmt.Sprintf("- **%s:** %s\n", label, mdText(f.Error)))
			}

			if evidencePreview := previewString(f.ResponseBody, 500); evidencePreview != "" && evidencePreview != "<nil>" {
				sb.WriteString("- **Response Preview:**\n")
				sb.WriteString(fmt.Sprintf("  ```text\n  %s\n  ```\n", evidencePreview))
			}
			sb.WriteString("\n")
		}
	}

	return sb.Bytes()
}

func previewString(v any, maxLen int) string {
	if v == nil {
		return ""
	}
	s := fmt.Sprintf("%v", v)
	runes := []rune(s)
	if len(runes) > maxLen {
		return string(runes[:maxLen]) + "..."
	}
	return s
}
