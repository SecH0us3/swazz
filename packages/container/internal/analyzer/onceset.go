// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package analyzer

import (
	"sync"
	"sync/atomic"
)

// maxOnceKeys bounds an onceSet. Its keys are per operation and token location, so a run reaches
// it only on a target that makes up new field names; past it nothing new is reported.
const maxOnceKeys = 10000

// onceSet remembers the findings already reported in a run so a passive check reports a defect
// once, not once per payload. It is safe for concurrent use.
type onceSet struct {
	m sync.Map
	n atomic.Int64
}

// first reports whether key is new, and remembers it. Once the set is full every key counts as
// seen: the check stops reporting rather than grow without bound.
func (s *onceSet) first(key string) bool {
	if _, ok := s.m.Load(key); ok {
		return false
	}
	if s.n.Load() >= maxOnceKeys {
		return false
	}
	if _, loaded := s.m.LoadOrStore(key, struct{}{}); loaded {
		return false
	}
	s.n.Add(1)
	return true
}

func (s *onceSet) clear() {
	s.m.Clear()
	s.n.Store(0)
}
