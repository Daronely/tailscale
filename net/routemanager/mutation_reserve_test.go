// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package routemanager

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/gaissmai/bart"
)

func routeSnapshotValues(table *bart.Table[*PeerRoute]) map[netip.Prefix]PeerRoute {
	out := make(map[netip.Prefix]PeerRoute)
	for prefix, route := range table.All() {
		out[prefix] = *route
	}
	return out
}

func TestReservedMutationMatchesUnreserved(t *testing.T) {
	reserved, ordinary := New(t.Logf), New(t.Logf)
	apply := func(rm *RouteManager, reserve bool) Result {
		m := rm.Begin()
		m.upsertPeer(peer1()) // Reserve must also preserve already-staged work.
		if reserve {
			m.Reserve(6)
		}
		m.upsertPeer(peer2())
		m.RemovePeer(1)
		changed := peer1()
		changed.Jailed = true
		changed.Routes = []netip.Prefix{pfx("192.168.0.0/16")}
		m.upsertPeer(changed)
		m.SetPrefs(Prefs{RouteAll: true})
		m.SetTailnetConfig(TailnetConfig{OneCGNAT: true})
		res := m.Commit()
		if m.ops != nil {
			t.Fatal("committed transaction retains staging buffer")
		}
		return res
	}
	got, want := apply(reserved, true), apply(ordinary, false)
	if !reflect.DeepEqual(routeSnapshotValues(reserved.Outbound()), routeSnapshotValues(ordinary.Outbound())) || !reserved.OSRoutes().Equal(ordinary.OSRoutes()) {
		t.Fatal("reservation changed routing results")
	}
	got.Outbound, want.Outbound = nil, nil
	got.OSRoutes, want.OSRoutes = nil, nil
	if !reflect.DeepEqual(got, want) {
		t.Fatal("reservation changed commit result")
	}
	// Prefix slices must survive clearing the batch that originally held them.
	wantOutbound(t, reserved, "192.168.1.1", k1, true)
	wantOutbound(t, reserved, "100.64.0.2", k2, true)
}

func TestReservedMutationRelease(t *testing.T) {
	for _, discard := range []bool{false, true} {
		m := New(t.Logf).Begin()
		m.Reserve(100)
		if discard {
			m.upsertPeer(peer1())
			m.Discard()
		} else {
			m.Commit()
		}
		if m.ops != nil {
			t.Fatal("finished mutation retained reserved storage")
		}
	}
}

func TestReserveFinishedMutationPanics(t *testing.T) {
	m := New(t.Logf).Begin()
	m.Commit()
	defer func() {
		if recover() == nil {
			t.Error("Reserve on finished mutation did not panic")
		}
	}()
	m.Reserve(1)
}
