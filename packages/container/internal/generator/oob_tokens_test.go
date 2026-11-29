// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package generator

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"swazz-engine/internal/generator/payloads"
	"swazz-engine/internal/oob"
	"swazz-engine/internal/swagger"
)

var tokenRe = regexp.MustCompile(`[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}`)

func oobOnlyGenerator(store *oob.Store) *Generator {
	g := New(nil, swagger.ProfileMalicious, swagger.Settings{
		OOBServerURL: "https://oob.example",
		PayloadCategories: map[swagger.FuzzingProfile][]string{
			swagger.ProfileMalicious: {payloads.CatOOBInteraction},
		},
	})
	g.RunID = "run-1"
	g.Endpoint = "POST /hook"
	g.OOBStore = store
	return g
}

// tokensIn returns the UUIDs in the text form of v, sorted.
func tokensIn(v any) []string {
	got := tokenRe.FindAllString(fmt.Sprint(v), -1)
	sort.Strings(got)
	return got
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

// TakeOOBTokens reports exactly the tokens in the values generated since the last take, each one
// registered in the run's store, and forgets them.
func TestTakeOOBTokens_Body(t *testing.T) {
	store := oob.NewStore()
	g := oobOnlyGenerator(store)
	schema := &swagger.SchemaProperty{Type: "object", Properties: map[string]*swagger.SchemaProperty{
		"url":    {Type: "string"},
		"nested": {Type: "object", Properties: map[string]*swagger.SchemaProperty{"cb": {Type: "string"}}},
		"list":   {Type: "array", Items: &swagger.SchemaProperty{Type: "string"}},
	}}

	seen := 0
	for i := range 32 {
		// BuildObject can leave fields out, so a request may carry no token: then none is taken.
		obj := g.BuildObject(schema)
		want := tokensIn(obj)
		seen += len(want)
		got := g.TakeOOBTokens()
		if fmt.Sprint(sorted(got)) != fmt.Sprint(want) {
			t.Fatalf("request %d: took %v, values carry %v", i, sorted(got), want)
		}
		for _, tok := range got {
			if _, ok := store.GetAndRemoveUUID(tok); !ok {
				t.Fatalf("token %s not registered", tok)
			}
		}
		if again := g.TakeOOBTokens(); len(again) != 0 {
			t.Fatalf("tokens not forgotten after a take: %v", again)
		}
	}
	if seen == 0 {
		t.Fatal("no request carried an OOB token")
	}
}

// Security header values carry their tokens the same way.
func TestTakeOOBTokens_SecurityHeaders(t *testing.T) {
	store := oob.NewStore()
	g := oobOnlyGenerator(store)

	headers := g.GenerateSecurityHeaders()
	want := tokensIn(headers)
	if len(want) == 0 {
		t.Fatalf("no OOB token in the security headers: %v", headers)
	}
	got := g.TakeOOBTokens()
	if fmt.Sprint(sorted(got)) != fmt.Sprint(want) {
		t.Fatalf("took %v, headers carry %v", sorted(got), want)
	}
	if store.Size() != len(want) {
		t.Fatalf("store holds %d tokens, want %d", store.Size(), len(want))
	}
}

// Without a store nothing is registered, so nothing is recorded for a take either.
func TestTakeOOBTokens_NoStore(t *testing.T) {
	g := oobOnlyGenerator(nil)
	v := g.Generate("url", &swagger.SchemaProperty{Type: "string"})
	if len(tokensIn(v)) == 0 {
		t.Fatalf("expected an OOB payload, got %v", v)
	}
	g.GenerateSecurityHeaders()
	if got := g.TakeOOBTokens(); len(got) != 0 {
		t.Fatalf("took %v from a generator without a store", got)
	}
}

// Without an OOB server no payload of the OOB category is sent, in any place one goes: a string
// value, a security header or an upload. Before, they pointed at a loopback default nothing heard.
func TestOOB_NoServerNoPayload(t *testing.T) {
	g := New(nil, swagger.ProfileMalicious, swagger.Settings{})
	g.OOBStore = oob.NewStore()
	for range 400 {
		v := g.Generate("url", &swagger.SchemaProperty{Type: "string"})
		if s, _ := v.(string); strings.Contains(s, "api/oob") || strings.Contains(s, oobPlaceholder) {
			t.Fatalf("OOB payload sent without a server: %q", s)
		}
	}
	for range 20 {
		for _, v := range g.GenerateSecurityHeaders() {
			if strings.Contains(v, "api/oob") || strings.Contains(v, oobPlaceholder) {
				t.Fatalf("OOB header sent without a server: %q", v)
			}
		}
	}
	if g.OOBStore.Size() != 0 {
		t.Fatalf("%d tokens registered without a server", g.OOBStore.Size())
	}
	if g.isCategoryEnabled(payloads.CatOOBInteraction) {
		t.Fatal("the OOB category is enabled without a server")
	}
}

// With a DNS zone, a callback URL carries its token in the host too, keeping the listener's port
// and path, and the token registered is the one in both places. Random: run with -count=100.
func TestOOBURL_DNSHost(t *testing.T) {
	store := oob.NewStore()
	g := oobOnlyGenerator(store)
	g.oobServerURL = "http://203.0.113.5:8099"
	g.OOBDNSDomain = "OOB.Example."
	v, _ := g.Generate("url", &swagger.SchemaProperty{Type: "string"}).(string)
	toks := g.TakeOOBTokens()
	if len(toks) != 1 {
		t.Fatalf("took %v for %q", toks, v)
	}
	tok := toks[0]
	want := "http://" + oob.TokenLabel(tok) + ".oob.example:8099/api/oob/run-1/" + tok
	if v != want {
		t.Fatalf("got %q, want %q", v, want)
	}
	ctx, ok := store.GetAndRemoveUUID(tok)
	if !ok || ctx.Param != "field url" || ctx.SentAt.IsZero() {
		t.Fatalf("context %+v", ctx)
	}
}

// The planner plans as many malicious iterations as the generator's payloads need: body
// iterations for every string category, then the security-header ones (i >= BodyIterations).
// It once counted fewer, so the security headers and the later string categories (in-band SSRF
// among them) were never sent.
func TestMinIterationsNeeded_MatchesGenerator(t *testing.T) {
	for _, s := range []swagger.Settings{
		{},
		{OOBServerURL: "https://oob.example"},
		{PayloadCategories: map[swagger.FuzzingProfile][]string{swagger.ProfileMalicious: {payloads.CatMaliciousSSRF, payloads.CatOOBInteraction}}},
		{OOBServerURL: "https://oob.example", PayloadCategories: map[swagger.FuzzingProfile][]string{swagger.ProfileMalicious: {payloads.CatOOBInteraction}}},
	} {
		g := New(nil, swagger.ProfileMalicious, s)
		want := g.BodyIterations() + g.SecurityHeaderIterations()
		if got := MinIterationsNeeded(swagger.ProfileMalicious, s); got != want {
			t.Fatalf("%+v: MinIterationsNeeded = %d, generator needs %d", s, got, want)
		}
	}
}
