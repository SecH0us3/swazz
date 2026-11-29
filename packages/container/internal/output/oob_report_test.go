// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package output

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/classifier"
)

// oobCmdiFinding is a confirmed OOB callback for a command payload, as the collector makes it:
// no response, the callback's evidence in Error, and the payload's taxonomy (CWE-78, not SSRF).
func oobCmdiFinding() *classifier.Finding {
	return &classifier.Finding{
		RuleID:        "swazz/oob-interaction",
		Level:         classifier.SeverityError,
		Method:        "POST",
		Endpoint:      "/exec",
		ResolvedPath:  "/exec",
		Profile:       "MALICIOUS",
		Payload:       "curl http://cb.example/api/oob/r/t",
		Source:        classifier.SourceOOBCallback,
		CWEIDs:        []string{"CWE-78"},
		OWASPCategory: []string{"A05:2025 Injection"},
		Error:         `token=t | protocol=http | param=field host | source=203.0.113.7:4242 | user-agent="[click](https://evil.example) <b>x</b> ` + "`code`" + `"`,
	}
}

func TestOOBFinding_SARIF(t *testing.T) {
	out := ToSARIF([]*classifier.Finding{oobCmdiFinding()}, "1", "https://api.example")
	res := out["runs"].([]map[string]any)[0]["results"].([]map[string]any)[0]
	props := res["properties"].(map[string]any)
	assert.Equal(t, []string{"CWE-78"}, props["cwe"], "the finding carries its own CWE, not only its rule's")
	assert.Equal(t, []string{"A05:2025 Injection"}, props["owaspCategory"])

	msg := res["message"].(map[string]any)
	text := msg["text"].(string)
	assert.NotContains(t, text, "TIMEOUT", "an OOB callback is no timeout")
	assert.Contains(t, text, "OOB callback")
	assert.Contains(t, text, "param=field host")

	md := msg["markdown"].(string)
	assert.Contains(t, md, "**Evidence:**")
	assert.Contains(t, md, "**Status:** OOB callback")
	assert.NotContains(t, md, "[click](", "an attacker's User-Agent does not become a link")
	assert.NotContains(t, md, "<b>", "nor HTML")
	assert.Contains(t, md, `\[click\]`)
}

func TestOOBFinding_HTML(t *testing.T) {
	page := ToHTML([]*classifier.Finding{oobCmdiFinding()}, nil)
	assert.NotContains(t, page, "HTTP 0", "an OOB callback has no HTTP status")
	assert.Contains(t, page, "OOB callback")
	assert.Contains(t, page, "<h4>Evidence</h4>")
	assert.Contains(t, page, "param=field host")
	assert.Contains(t, page, "source=203.0.113.7:4242")
	assert.NotContains(t, page, "<b>x</b>", "evidence is escaped")
}

func TestOOBFinding_Markdown(t *testing.T) {
	md := string(ToMarkdown([]*classifier.Finding{oobCmdiFinding()}, nil, "1"))
	assert.Contains(t, md, "- **Evidence:** token=t")
	assert.Contains(t, md, "param=field host")
	assert.Contains(t, md, "- **Source:** `oob_callback`")
	assert.NotContains(t, md, "[click](")
	assert.NotContains(t, md, "<b>")
}

func TestMarkdownEscaping(t *testing.T) {
	assert.Equal(t, `a \[b\](c) \<i\> \*x\* \_y\_ \`+"`"+`z\`+"`"+` \| \~ \&amp; line`, mdText("a [b](c) <i> *x* _y_ `z` | ~ &amp;\nline"))
	assert.Equal(t, "`GET /x`", mdCode("GET /x"))
	code := mdCode("a`b``c")
	require.True(t, strings.HasPrefix(code, "``` "))
	assert.Equal(t, "``` a`b``c ```", code, "the delimiter outruns any backtick run inside")
	assert.NotContains(t, mdCode("a\nb"), "\n")
}
