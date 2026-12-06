// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// Package privilege holds the one definition of what a privileged API function is, how roles
// rank against each other, and how an identity's deny patterns match a request. The BFLA check
// (internal/runner/bola) and the OWASP classifier both use it, so their notions of "admin
// endpoint" cannot drift apart.
//
// Non-goals: this package does not discover roles or credentials, and it never decides what is
// sent to the target; it only classifies requests swazz has already made.
package privilege

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// privilegedPathRx matches a path segment that marks an administrative or internal function:
// admin, internal, manage, system, config, root, roles, permissions, superuser.
var privilegedPathRx = regexp.MustCompile(`(?i)/admin|/internal|/manage|/system|/config|/root|/roles|/permissions|/superuser`)

// privilegedWordRx is the same vocabulary as whole words of a name that is not a path (an
// operationId or a tag, split at camelCase humps first). "config" is left out: getConfig is
// usually public.
var privilegedWordRx = regexp.MustCompile(`(?i)(^|[^a-z])(admin|internal|manage|management|system|superuser|root|roles|permissions)([^a-z]|$)`)

// privilegedScopeRx matches an OAuth scope that grants administrative rights, such as admin,
// admin:users, users:admin, manage:billing or write:all.
var privilegedScopeRx = regexp.MustCompile(`(?i)(^|[:._\-/])(admin|superuser|root|manage)([:._\-/]|$)|^(write|delete):(all|\*)$`)

// IsPrivilegedPath reports whether an API path looks like an administrative or internal
// function.
func IsPrivilegedPath(p string) bool {
	return privilegedPathRx.MatchString(p)
}

// Endpoint is what the spec says about an operation, for IsPrivilegedEndpoint.
type Endpoint struct {
	Path           string
	OperationID    string
	Tags           []string
	SecurityScopes []string
}

// IsPrivilegedEndpoint reports whether an operation looks like an administrative function, and
// why: its path, operationId, a tag, or a security scope it requires.
func IsPrivilegedEndpoint(ep Endpoint) (bool, string) {
	if IsPrivilegedPath(ep.Path) {
		return true, "path " + ep.Path
	}
	if ep.OperationID != "" && privilegedWordRx.MatchString(splitCamel(ep.OperationID)) {
		return true, "operationId " + ep.OperationID
	}
	for _, t := range ep.Tags {
		if privilegedWordRx.MatchString(splitCamel(t)) {
			return true, "tag " + t
		}
	}
	for _, s := range ep.SecurityScopes {
		if privilegedScopeRx.MatchString(s) {
			return true, "scope " + s
		}
	}
	return false, ""
}

// splitCamel puts a space before each upper-case letter that follows a lower-case one, so
// "adminListUsers" and "deleteUserAdmin" expose "admin" as a word.
func splitCamel(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i, r := range s {
		if i > 0 && r >= 'A' && r <= 'Z' {
			prev := s[i-1]
			if prev >= 'a' && prev <= 'z' {
				b.WriteByte(' ')
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

// roleRanks orders the role names swazz understands. A higher rank holds more privileges.
var roleRanks = map[string]int{
	"anonymous": 0, "guest": 10, "viewer": 10, "readonly": 10, "read-only": 10,
	"user": 20, "member": 20, "customer": 20,
	"editor": 30, "support": 30,
	"manager": 40, "moderator": 40, "staff": 40,
	"admin": 50, "administrator": 50,
	"owner": 60, "superadmin": 60, "superuser": 60, "root": 60,
}

// RoleRank returns a role's rank and whether swazz knows the role. Names are compared
// case-insensitively with surrounding space trimmed.
func RoleRank(role string) (int, bool) {
	r, ok := roleRanks[strings.ToLower(strings.TrimSpace(role))]
	return r, ok
}

// KnownRoles lists the role names RoleRank accepts, for validation messages.
func KnownRoles() []string {
	return []string{"guest", "viewer", "readonly", "user", "member", "customer", "editor", "support",
		"manager", "moderator", "staff", "admin", "administrator", "owner", "superadmin", "superuser", "root"}
}

// LessPrivileged reports whether role is ranked below primary. An empty primary role means the
// main credentials are taken to be the most privileged ones, so any known role is below it.
// An unknown role is never below anything: swazz does not guess.
func LessPrivileged(role, primary string) bool {
	r, ok := RoleRank(role)
	if !ok {
		return false
	}
	if strings.TrimSpace(primary) == "" {
		return true
	}
	p, ok := RoleRank(primary)
	return ok && r < p
}

// ValidateRole returns an error for a non-empty role swazz does not know.
func ValidateRole(role string) error {
	if strings.TrimSpace(role) == "" {
		return nil
	}
	if _, ok := RoleRank(role); !ok {
		return fmt.Errorf("unknown role %q (known roles: %s)", role, strings.Join(KnownRoles(), ", "))
	}
	return nil
}

// DenyRule is one compiled deny pattern: an optional HTTP method and a path pattern. In the
// pattern, * matches one path segment (or part of one), and a trailing /** matches the rest of
// the path at any depth.
type DenyRule struct {
	Method  string // upper case; empty matches any method
	Pattern string // cleaned, starts with /
	prefix  string // set when the pattern ends in /**: the part before it
}

var methodRx = regexp.MustCompile(`^[A-Za-z]+$`)

// ParseDenyRule compiles "DELETE /admin/*", "/admin/**" or "/internal/users/{id}". It fails
// closed: a pattern it cannot read is an error, never a rule that matches nothing.
func ParseDenyRule(raw string) (DenyRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DenyRule{}, fmt.Errorf("empty deny pattern")
	}
	var rule DenyRule
	if fields := strings.Fields(s); len(fields) == 2 {
		if !methodRx.MatchString(fields[0]) {
			return DenyRule{}, fmt.Errorf("deny pattern %q: %q is not an HTTP method", raw, fields[0])
		}
		rule.Method = strings.ToUpper(fields[0])
		s = fields[1]
	} else if len(fields) != 1 {
		return DenyRule{}, fmt.Errorf("deny pattern %q: expected \"[METHOD] /path\"", raw)
	}
	if !strings.HasPrefix(s, "/") {
		return DenyRule{}, fmt.Errorf("deny pattern %q: path must start with /", raw)
	}
	if strings.HasSuffix(s, "/**") {
		rule.prefix = path.Clean("/" + strings.TrimSuffix(s, "/**"))
		if strings.Contains(rule.prefix, "**") {
			return DenyRule{}, fmt.Errorf("deny pattern %q: ** is only allowed as the last segment", raw)
		}
		if _, err := path.Match(rule.prefix, rule.prefix); err != nil {
			return DenyRule{}, fmt.Errorf("deny pattern %q: %w", raw, err)
		}
		rule.Pattern = s
		return rule, nil
	}
	if strings.Contains(s, "**") {
		return DenyRule{}, fmt.Errorf("deny pattern %q: ** is only allowed as the last segment", raw)
	}
	rule.Pattern = path.Clean(s)
	if _, err := path.Match(rule.Pattern, "/"); err != nil {
		return DenyRule{}, fmt.Errorf("deny pattern %q: %w", raw, err)
	}
	return rule, nil
}

// ParseDenyRules compiles every pattern, failing on the first one it cannot read.
func ParseDenyRules(raw []string) ([]DenyRule, error) {
	rules := make([]DenyRule, 0, len(raw))
	for _, r := range raw {
		rule, err := ParseDenyRule(r)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// NormalizePath unescapes a request path and cleans it, so "/api/../admin/%75sers" and
// "/admin/users" compare equal. A path that does not unescape is returned cleaned as is.
func NormalizePath(p string) string {
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// Matches reports whether the rule covers a request: the method must match (when the rule names
// one), and the pattern must match either the spec's path template or the normalized path that
// was sent.
func (r DenyRule) Matches(method, template, sentPath string) bool {
	if r.Method != "" && !strings.EqualFold(r.Method, method) {
		return false
	}
	for _, p := range []string{path.Clean(template), NormalizePath(sentPath)} {
		if p == "." || p == "" {
			continue
		}
		if r.prefix != "" {
			if prefixMatches(r.prefix, p) {
				return true
			}
			continue
		}
		if ok, _ := path.Match(r.Pattern, p); ok {
			return true
		}
	}
	return false
}

// prefixMatches reports whether p is the prefix pattern itself or lies under it: the pattern is
// matched against p's leading segments, one segment for each of the pattern's.
func prefixMatches(prefix, p string) bool {
	if prefix == "/" {
		return true
	}
	want := strings.Count(prefix, "/")
	segs := strings.SplitAfterN(p, "/", want+2)
	if len(segs) < want+1 {
		return false
	}
	head := strings.TrimSuffix(strings.Join(segs[:want+1], ""), "/")
	ok, _ := path.Match(prefix, head)
	return ok
}

// MatchAny returns the first rule that covers the request.
func MatchAny(rules []DenyRule, method, template, sentPath string) (DenyRule, bool) {
	for _, r := range rules {
		if r.Matches(method, template, sentPath) {
			return r, true
		}
	}
	return DenyRule{}, false
}

// String renders the rule as it was written, with the method if one was given.
func (r DenyRule) String() string {
	if r.Method == "" {
		return r.Pattern
	}
	return r.Method + " " + r.Pattern
}
