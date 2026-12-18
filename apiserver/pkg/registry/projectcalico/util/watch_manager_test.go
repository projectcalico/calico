// Copyright (c) 2026 Tigera, Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package util_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"k8s.io/apimachinery/pkg/watch"

	"github.com/projectcalico/calico/apiserver/pkg/registry/projectcalico/util"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
)

// requestScopedWatch is a policy watch whose Stop ends the request it was
// served on. The real policy Watch handlers behave this way, so stopping a
// watch wakes the WatchManager goroutine that forgets it.
type requestScopedWatch struct {
	watch.Interface
	endRequest context.CancelFunc
	stopped    atomic.Bool

	// onStop, if set, runs inside Stop, standing in for a client that reconnects
	// the moment its watch ends.
	onStop func()
}

func (w *requestScopedWatch) Stop() {
	w.stopped.Store(true)
	w.Interface.Stop()
	if w.onStop != nil {
		w.onStop()
	}
	w.endRequest()
}

// addPolicyWatch registers a new request-scoped policy watch with m and
// returns it so the test can see whether m stopped it.
func addPolicyWatch(m *util.WatchManager, id string) *requestScopedWatch {
	ctx, cancel := context.WithCancel(context.Background())
	w := &requestScopedWatch{Interface: watch.NewEmptyWatch(), endRequest: cancel}
	m.AddWatch(util.WatchRecord{ID: id, Kind: v3.KindNetworkPolicy, Watch: w, Ctx: ctx})
	return w
}

// tierAdded is the syncer update for a newly created tier.
func tierAdded(name string) []api.Update {
	return []api.Update{{
		KVPair:     model.KVPair{Key: model.ResourceKey{Kind: v3.KindTier, Name: name}, Value: v3.NewTier()},
		UpdateType: api.UpdateTypeKVNew,
	}}
}

// tierDeleted is the syncer update for a deleted tier, which carries no value.
func tierDeleted(name string) []api.Update {
	return []api.Update{{
		KVPair:     model.KVPair{Key: model.ResourceKey{Kind: v3.KindTier, Name: name}},
		UpdateType: api.UpdateTypeKVDeleted,
	}}
}

func TestWatchManagerStopsPolicyWatchesWhenATierIsAdded(t *testing.T) {
	m := util.NewWatchManager(nil)
	var watches []*requestScopedWatch
	for i := range 3 {
		watches = append(watches, addPolicyWatch(m, fmt.Sprintf("watch-%d", i)))
	}

	m.OnUpdates(tierAdded("new-tier"))

	for i, w := range watches {
		if !w.stopped.Load() {
			t.Errorf("watch %d is still open after a tier was added", i)
		}
	}
}

// A deleted tier takes nothing away from an open watch, so the watches stay open.
func TestWatchManagerKeepsPolicyWatchesWhenATierIsDeleted(t *testing.T) {
	m := util.NewWatchManager(nil)
	w := addPolicyWatch(m, "watch")
	t.Cleanup(w.Stop)

	m.OnUpdates(tierDeleted("old-tier"))

	if w.stopped.Load() {
		t.Error("watch was stopped by a tier delete")
	}
}

// Each tier add stops every watch, and each stopped watch removes itself from
// the manager on its own goroutine. Those removals run alongside OnUpdates, which
// once crashed calico-apiserver with a nil pointer inside sync.Map.
func TestWatchManagerSurvivesWatchesEndingDuringATierAdd(t *testing.T) {
	m := util.NewWatchManager(nil)
	for round := range 500 {
		for i := range 50 {
			addPolicyWatch(m, fmt.Sprintf("round-%d-watch-%d", round, i))
		}
		m.OnUpdates(tierAdded(fmt.Sprintf("tier-%d", round)))
	}

	// The manager must still track and stop a watch added after all that churn.
	w := addPolicyWatch(m, "last-watch")
	m.OnUpdates(tierAdded("last-tier"))
	if !w.stopped.Load() {
		t.Error("watch added after the churn was not stopped by a tier add")
	}
}

// A client can reconnect while a tier add is still stopping the other watches.
// The manager either stops that new watch in the same pass or keeps tracking
// it, so the next tier add stops it. Dropping it untracked would leave it open
// and blind to that next tier.
func TestWatchManagerTracksWatchesThatStartDuringATierAdd(t *testing.T) {
	m := util.NewWatchManager(nil)

	// Each original watch starts a replacement from inside its Stop, so the
	// replacements are registered while OnUpdates is still walking the records.
	var replacements []*requestScopedWatch
	for i := range 50 {
		w := addPolicyWatch(m, fmt.Sprintf("watch-%d", i))
		w.onStop = func() {
			replacements = append(replacements, addPolicyWatch(m, fmt.Sprintf("replacement-%d", i)))
		}
	}
	m.OnUpdates(tierAdded("first-tier"))
	if len(replacements) != 50 {
		t.Fatalf("expected 50 replacement watches, got %d", len(replacements))
	}

	// The first pass may have missed some replacements, so the second must stop them.
	m.OnUpdates(tierAdded("second-tier"))
	for i, w := range replacements {
		if !w.stopped.Load() {
			t.Errorf("replacement watch %d is still open after a second tier add", i)
		}
	}
}
