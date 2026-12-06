// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package privilege

import "testing"

func TestIsPrivilegedEndpoint(t *testing.T) {
	cases := []struct {
		name string
		ep   Endpoint
		want bool
	}{
		{"admin path", Endpoint{Path: "/api/admin/users"}, true},
		{"internal path", Endpoint{Path: "/internal/jobs"}, true},
		{"plain path", Endpoint{Path: "/api/users/{id}"}, false},
		{"administrator-ish word in path still matches /admin prefix", Endpoint{Path: "/administration"}, true},
		{"camelCase operationId", Endpoint{Path: "/users", OperationID: "adminDeleteUser"}, true},
		{"operationId with admin suffix", Endpoint{Path: "/users", OperationID: "deleteUserAdmin"}, true},
		{"snake operationId", Endpoint{Path: "/users", OperationID: "manage_users"}, true},
		{"getConfig is not privileged", Endpoint{Path: "/settings", OperationID: "getConfig"}, false},
		{"badminton is not admin", Endpoint{Path: "/sports", OperationID: "listBadmintonCourts"}, false},
		{"admin tag", Endpoint{Path: "/users", Tags: []string{"Admin"}}, true},
		{"management tag", Endpoint{Path: "/users", Tags: []string{"User Management"}}, true},
		{"plain tag", Endpoint{Path: "/users", Tags: []string{"users"}}, false},
		{"admin scope", Endpoint{Path: "/users", SecurityScopes: []string{"users:admin"}}, true},
		{"write all scope", Endpoint{Path: "/users", SecurityScopes: []string{"write:all"}}, true},
		{"read scope", Endpoint{Path: "/users", SecurityScopes: []string{"read:users"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, why := IsPrivilegedEndpoint(tc.ep)
			if got != tc.want {
				t.Fatalf("IsPrivilegedEndpoint(%+v) = %v (%s), want %v", tc.ep, got, why, tc.want)
			}
			if got && why == "" {
				t.Fatal("a privileged endpoint must say why")
			}
		})
	}
}

func TestLessPrivileged(t *testing.T) {
	cases := []struct {
		role, primary string
		want          bool
	}{
		{"user", "admin", true},
		{"User", " ADMIN ", true},
		{"admin", "user", false},
		{"admin", "admin", false},
		{"user", "", true},          // unset primary: the main credentials are the most privileged
		{"unknown", "admin", false}, // an unknown role is never ranked
		{"user", "unknown", false},
		{"", "admin", false},
		{"guest", "user", true},
	}
	for _, tc := range cases {
		if got := LessPrivileged(tc.role, tc.primary); got != tc.want {
			t.Errorf("LessPrivileged(%q, %q) = %v, want %v", tc.role, tc.primary, got, tc.want)
		}
	}
}

func TestValidateRole(t *testing.T) {
	for _, ok := range []string{"", "user", "Admin", " owner "} {
		if err := ValidateRole(ok); err != nil {
			t.Errorf("ValidateRole(%q) = %v, want nil", ok, err)
		}
	}
	if err := ValidateRole("wizard"); err == nil {
		t.Error("ValidateRole(\"wizard\") = nil, want an error")
	}
}

func TestParseDenyRuleErrors(t *testing.T) {
	for _, bad := range []string{"", "   ", "admin/users", "GET admin", "GE7 /admin", "GET /a /b", "/a/**/b", "/a/**x", "/[a"} {
		if _, err := ParseDenyRule(bad); err == nil {
			t.Errorf("ParseDenyRule(%q) = nil error, want one", bad)
		}
	}
}

func TestDenyRuleMatches(t *testing.T) {
	cases := []struct {
		pattern, method, template, sent string
		want                            bool
	}{
		{"/admin/users", "GET", "/admin/users", "/admin/users", true},
		{"/admin/users", "POST", "/admin/users", "/admin/users", true},
		{"DELETE /admin/users", "GET", "/admin/users", "/admin/users", false},
		{"delete /admin/users", "DELETE", "/admin/users", "/admin/users", true},
		{"/admin/*", "GET", "/admin/users", "/admin/users", true},
		{"/admin/*", "GET", "/admin/users/{id}", "/admin/users/7", false},
		{"/admin/**", "GET", "/admin/users/{id}", "/admin/users/7", true},
		{"/admin/**", "GET", "/admin", "/admin", true},
		{"/admin/**", "GET", "/administrator", "/administrator", false},
		{"/api/*/admin/**", "GET", "/api/{v}/admin/x/y", "/api/v1/admin/x/y", true},
		{"/**", "GET", "/anything", "/anything", true},
		// The pattern matches the template even when the sent path carries a concrete ID.
		{"/users/{id}/roles", "PUT", "/users/{id}/roles", "/users/42/roles", true},
		// Normalized before comparing: dot segments, percent-encoding.
		{"/admin/users", "GET", "/x", "/api/../admin/users", true},
		{"/admin/users", "GET", "/x", "/admin/%75sers", true},
		{"/admin/users", "GET", "/x", "/admin/./users/", true},
		{"/admin/**", "GET", "/x", "/public/%2e%2e/admin/secret", true},
		// Case matters in paths, as it does on most servers.
		{"/admin/users", "GET", "/Admin/Users", "/Admin/Users", false},
	}
	for _, tc := range cases {
		rule, err := ParseDenyRule(tc.pattern)
		if err != nil {
			t.Fatalf("ParseDenyRule(%q): %v", tc.pattern, err)
		}
		if got := rule.Matches(tc.method, tc.template, tc.sent); got != tc.want {
			t.Errorf("%q.Matches(%s %s, sent %s) = %v, want %v", tc.pattern, tc.method, tc.template, tc.sent, got, tc.want)
		}
	}
}

func TestMatchAnyAndString(t *testing.T) {
	rules, err := ParseDenyRules([]string{"GET /public", "DELETE /admin/**"})
	if err != nil {
		t.Fatal(err)
	}
	r, ok := MatchAny(rules, "DELETE", "/admin/users/{id}", "/admin/users/1")
	if !ok || r.String() != "DELETE /admin/**" {
		t.Fatalf("MatchAny = %v, %v; want DELETE /admin/**", r, ok)
	}
	if _, ok := MatchAny(rules, "GET", "/admin/users", "/admin/users"); ok {
		t.Fatal("GET /admin/users must not match DELETE /admin/** or GET /public")
	}
	if _, err := ParseDenyRules([]string{"/ok", "bad"}); err == nil {
		t.Fatal("ParseDenyRules must fail on the first unreadable pattern")
	}
}
