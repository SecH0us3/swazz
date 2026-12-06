// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// Package payloads — category registry for dynamic UI catalog.
// Each profile exposes a list of named categories with their payload slices.
// The generator uses the enabled category IDs to filter which payloads to apply.
package payloads

// ─── Category IDs ──────────────────────────────────────────────────────────

// Boundary category IDs
const (
	CatBoundaryStrings    = "boundary_strings"
	CatBoundaryIntegers   = "boundary_integers"
	CatBoundaryNumbers    = "boundary_numbers"
	CatBoundaryDates      = "boundary_dates"
	CatBoundaryBooleans   = "boundary_booleans"
	CatBoundaryArrays     = "boundary_arrays"
	CatBoundaryUUIDs      = "boundary_uuids"
	CatBoundaryFileUpload = "boundary_file_upload"
)

// Malicious category IDs
const (
	CatMaliciousSQLi               = "malicious_sqli"
	CatMaliciousXSS                = "malicious_xss"
	CatMaliciousPathTraversal      = "malicious_path_traversal"
	CatMaliciousEncoding           = "malicious_encoding"
	CatMaliciousNumbers            = "malicious_numbers"
	CatMaliciousDates              = "malicious_dates"
	CatMaliciousBooleans           = "malicious_booleans"
	CatMaliciousTypeConfusion      = "malicious_type_confusion"
	CatHostInjection               = "malicious_host_injection"
	CatCORSMisconfig               = "malicious_cors_misconfig"
	CatIPSpoofing                  = "malicious_ip_spoofing"
	CatJWTManipulation             = "malicious_jwt_manipulation"
	CatOOBInteraction              = "malicious_oob_interaction"
	CatMaliciousCmdi               = "malicious_cmdi"
	CatMaliciousSSTI               = "malicious_ssti"
	CatMaliciousXXE                = "malicious_xxe"
	CatMaliciousPrototypePollution = "malicious_prototype_pollution"
	CatMaliciousNoSQLi             = "malicious_nosqli"
	CatMaliciousSSRF               = "malicious_ssrf"
	CatMaliciousMassAssignment     = "malicious_mass_assignment"
	CatMaliciousGraphQL            = "malicious_graphql"
	CatMaliciousFileUpload         = "malicious_file_upload"
)

// Random category IDs (single bucket for all random generators)
const (
	CatRandomValues = "random_values"
)

// ─── Exported sub-slices (same package — direct reference to private vars) ─

// These are the typed []any views used in BoundaryCategories / MaliciousCategories
// so the generator can filter by active category IDs.

var (
	MaliciousSQLi               = toAny(maliciousSQLi)
	MaliciousXSS                = toAny(maliciousXSS)
	MaliciousPathTraversal      = toAny(maliciousPathTraversal)
	MaliciousEncoding           = toAny(maliciousEncoding)
	MaliciousOOB                = toAny(maliciousOOB)
	MaliciousCmdi               = toAny(maliciousCmdi)
	MaliciousSSTI               = toAny(maliciousSSTI)
	MaliciousXXE                = toAny(maliciousXXE)
	MaliciousPrototypePollution = toAny(maliciousPrototypePollution)
	MaliciousNoSQLi             = toAny(maliciousNoSQLi)
	MaliciousSSRF               = toAny(maliciousSSRF)
	MaliciousMassAssignment     = toAny(maliciousMassAssignment)
	MaliciousGraphQL            = toAny(maliciousGraphQL)
)

func toAny[T any](in []T) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

// ─── Catalog entry helpers ─────────────────────────────────────────────────

// Category describes a payload category with its slice for count reporting.
type Category struct {
	ID          string
	Label       string
	Description string
	Items       []any
}

// BoundaryCategories lists all boundary categories in display order.
var BoundaryCategories = []Category{
	{ID: CatBoundaryStrings, Label: "Strings", Description: "Empty, whitespace, long strings, Unicode, 512KB–100MB payloads (those over the scan's max payload size are not sent)", Items: BoundaryStrings},
	{ID: CatBoundaryIntegers, Label: "Integers", Description: "Min/max int8–int64, overflow, JS safe integer limits", Items: BoundaryIntegers},
	{ID: CatBoundaryNumbers, Label: "Floats", Description: "NaN, ±Infinity, denormalized, max/min float64", Items: BoundaryNumbers},
	{ID: CatBoundaryDates, Label: "Dates", Description: "Epoch, Y2K38, far future, invalid leap-year dates", Items: BoundaryDates},
	{ID: CatBoundaryBooleans, Label: "Booleans", Description: "True/false, nil, string coercions (yes/no, 1/0)", Items: BoundaryBooleans},
	{ID: CatBoundaryArrays, Label: "Array Sizes", Description: "0, 1, 5, 10, 50, 100 element arrays", Items: toAny(BoundaryArraySizes)},
	{ID: CatBoundaryUUIDs, Label: "UUIDs", Description: "Nil UUID, max UUID, invalid format, empty string", Items: BoundaryUUIDs},
	{ID: CatBoundaryFileUpload, Label: "File Upload Boundaries", Description: "Empty file, 255-char filename, uncompressed size-limit probe", Items: toAny(BoundaryFileUploads(1024))},
}

// MaliciousCategories lists all malicious categories in display order.
var MaliciousCategories = []Category{
	{ID: CatMaliciousSQLi, Label: "SQL Injection", Description: "Classic SQLi, SLEEP, UNION, xp_cmdshell payloads", Items: MaliciousSQLi},
	{ID: CatMaliciousXSS, Label: "XSS", Description: "Script tags, event handlers, template injection, JS URIs", Items: MaliciousXSS},
	{ID: CatMaliciousPathTraversal, Label: "Path Traversal", Description: "Directory traversal, /etc/passwd, URL-encoded variants", Items: MaliciousPathTraversal},
	{ID: CatMaliciousEncoding, Label: "Encoding & Null Bytes", Description: "Null bytes, CRLF injection, zero-width chars, BOM, RTL override", Items: MaliciousEncoding},
	{ID: CatMaliciousNumbers, Label: "Number Abuse", Description: "NaN, ±Infinity, 1e500, hex/octal/binary strings, huge integers", Items: MaliciousNumbers},
	{ID: CatMaliciousDates, Label: "Date Abuse", Description: "Invalid dates, far-future, negative years, non-date strings", Items: MaliciousDates},
	{ID: CatMaliciousBooleans, Label: "Boolean Abuse", Description: "String coercions, null, empty, truthy/falsy edge cases", Items: MaliciousBooleans},
	{ID: CatMaliciousTypeConfusion, Label: "Type Confusion", Description: "Wrong types: nil, arrays, objects injected where scalars expected", Items: MaliciousTypeConfusion},
	{ID: CatHostInjection, Label: "Host Injection", Description: "Host header manipulation for SSRF, virtual host bypass", Items: toAny(HostInjection)},
	{ID: CatCORSMisconfig, Label: "CORS Misconfiguration", Description: "Origin header fuzzing for CORS bypass detection", Items: toAny(CORSOrigins)},
	{ID: CatIPSpoofing, Label: "IP Spoofing", Description: "X-Forwarded-For, X-Real-IP injection for access control bypass", Items: toAny(IPSpoofing)},
	{ID: CatJWTManipulation, Label: "JWT Manipulation", Description: "Authorization header fuzzing: alg:none, invalid tokens", Items: toAny(JWTManipulation)},
	{ID: CatOOBInteraction, Label: "OOB Interaction", Description: "Injects unique URLs to detect blind SSRF, XSS, XXE, and command injection", Items: MaliciousOOB},
	{ID: CatMaliciousCmdi, Label: "Command Injection", Description: "OS command injection payloads (e.g. ; id, | id, ; whoami, etc.)", Items: MaliciousCmdi},
	{ID: CatMaliciousSSTI, Label: "Server-Side Template Injection (SSTI)", Description: "Template injection payloads (e.g. {{7*7}}, ${7*7}, etc.)", Items: MaliciousSSTI},
	{ID: CatMaliciousXXE, Label: "XML External Entity (XXE)", Description: "XML external entity injection payloads for local file read", Items: MaliciousXXE},
	{ID: CatMaliciousPrototypePollution, Label: "Prototype Pollution", Description: "Object prototype injection (__proto__, constructor.prototype)", Items: MaliciousPrototypePollution},
	{ID: CatMaliciousNoSQLi, Label: "NoSQL Injection", Description: "MongoDB / BSON operator injection ($ne, $gt, $where, $regex)", Items: MaliciousNoSQLi},
	{ID: CatMaliciousSSRF, Label: "SSRF & Cloud Metadata", Description: "AWS IMDS, GCP metadata, Azure compute, Kubernetes SA tokens", Items: MaliciousSSRF},
	{ID: CatMaliciousMassAssignment, Label: "Mass Assignment", Description: "Privilege escalation and attribute tampering (role: admin, is_admin: true)", Items: MaliciousMassAssignment},
	{ID: CatMaliciousGraphQL, Label: "GraphQL Abuse", Description: "Introspection, field suggestions, and query depth batching DoS", Items: MaliciousGraphQL},
	{ID: CatMaliciousFileUpload, Label: "File Upload Validation", Description: "Non-destructive MIME/magic-bytes mismatch, truncated headers, traversal & double-extension filenames, SVG upload probes (EICAR probe is opt-in via enable_eicar_probe / --enable-eicar)", Items: toAny(MaliciousFileUploads)},
}

// RandomCategories lists all random categories.
var RandomCategories = []Category{
	{ID: CatRandomValues, Label: "Random Values", Description: "Format-aware random strings, numbers, UUIDs, emails, dates", Items: nil},
}
