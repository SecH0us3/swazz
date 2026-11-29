// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package main

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"swazz-engine/internal/runner"
	"swazz-engine/internal/swagger"
)

// Results queued just before the run's end event (late OOB callbacks found during --oob-wait)
// reach the reports: the CLI waits for the end event before it unsubscribes.
func TestConsumeRunEvents_LateResultsReachTheCollector(t *testing.T) {
	for range 20 {
		r := runner.New(&swagger.Config{RunID: "run"}, nil)
		events := r.Subscribe()
		var got atomic.Int32
		done, ended := consumeRunEvents(events, func(*swagger.FuzzResult) {
			time.Sleep(100 * time.Microsecond) // a slow consumer: the queue is still full when the run returns
			got.Add(1)
		}, func(swagger.RunStats) {})

		const late = 50
		for range late {
			r.Broadcast(runner.Event{Type: runner.EventResult, Data: &swagger.FuzzResult{}})
		}
		r.Broadcast(runner.Event{Type: runner.EventComplete})

		waitForRunEnd(ended, 5*time.Second)
		r.Unsubscribe(events)
		<-done
		assert.EqualValues(t, late, got.Load(), "results queued before the end event were dropped")
		r.Close()
	}
}

func TestWaitForRunEnd_Bounded(t *testing.T) {
	start := time.Now()
	waitForRunEnd(make(chan struct{}), 50*time.Millisecond)
	assert.Less(t, time.Since(start), 2*time.Second)
}
