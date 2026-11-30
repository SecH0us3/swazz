// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package analyzer

import (
	"swazz-engine/internal/sstistore"
	"swazz-engine/internal/swagger"
)

// AnalyzerRegistry aggregates multiple response analyzers and executes them in sequence.
type AnalyzerRegistry struct {
	analyzers []ResponseAnalyzer
	// reported holds, per once-per-run passive check (weak-token, deprecated-api-leak), what it
	// has reported; ResetRun empties them when a new run starts. Each check has its own set, so
	// one that fills its bound cannot silence the other.
	reported []*onceSet
}

// NewRegistry instantiates the default set of response body analyzers for one run: the SSTI
// analyzer recognises the randomized expressions that run registered in sstiStore. With a nil
// store it recognises only the fixed 7*7 and 7+'7' probes.
func NewRegistry(sstiStore *sstistore.Store) *AnalyzerRegistry {
	weakTokens, deprecated := &onceSet{}, &onceSet{}
	return &AnalyzerRegistry{
		reported: []*onceSet{weakTokens, deprecated},
		analyzers: []ResponseAnalyzer{
			&XSSAnalyzer{},
			&SQLiAnalyzer{},
			&StackTraceAnalyzer{},
			&SensitiveAnalyzer{},
			NewCRLFAnalyzer(),
			&CORSAnalyzer{},
			&CSPAnalyzer{},
			&SecurityHeadersAnalyzer{},
			&SizeAnalyzer{},
			NewCustomAnalyzer(),
			&TimingAnalyzer{},
			&PathTraversalAnalyzer{},
			&CmdiAnalyzer{},
			&SSTIAnalyzer{Store: sstiStore},
			&XXEAnalyzer{},
			&PrototypePollutionAnalyzer{},
			&NoSQLiAnalyzer{},
			&SSRFCloudMetadataAnalyzer{},
			&JWTTamperingAnalyzer{},
			&MassAssignmentAnalyzer{},
			&DPoPTamperingAnalyzer{},
			&GraphQLSecurityAnalyzer{},
			&GRPCStatusAnalyzer{},
			NewWSStatusAnalyzer(),
			&MCPStatusAnalyzer{},
			&FileUploadAnalyzer{},
			&WeakTokenAnalyzer{seen: weakTokens},
			&DeprecatedAPIAnalyzer{seen: deprecated},
		},
	}
}

// ResetRun forgets what the once-per-run checks reported, for a new run of the same registry.
func (r *AnalyzerRegistry) ResetRun() {
	if r == nil {
		return
	}
	for _, s := range r.reported {
		s.clear()
	}
}

// Analyze runs the inputs against all registered checkers and combines their findings.
func (r *AnalyzerRegistry) Analyze(input *AnalysisInput) []swagger.AnalysisFinding {
	defer input.release()
	var findings []swagger.AnalysisFinding
	for _, a := range r.analyzers {
		res := a.Analyze(input)
		if len(res) > 0 {
			findings = append(findings, res...)
		}
	}
	return findings
}
