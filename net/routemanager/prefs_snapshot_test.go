// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package routemanager

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func allPeerAllowedIPs(rm *RouteManager) map[key.NodePublic][]netip.Prefix {
	out := make(map[key.NodePublic][]netip.Prefix)
	for id, p := range rm.peers {
		if ips, ok := rm.PeerAllowedIPs(id); ok {
			out[p.Key] = ips
		}
	}
	return out
}

func checkAllowedIPDiff(t *testing.T, rm *RouteManager, stage func(*Mutation)) {
	t.Helper()
	before := allPeerAllowedIPs(rm)
	m := rm.Begin()
	stage(m)
	got := m.Commit().AllowedIPs
	after := allPeerAllowedIPs(rm)
	want := make(PeersWithRouteChanges)
	for k, ips := range before {
		if !slices.Equal(ips, after[k]) {
			want[k] = after[k]
		}
	}
	for k, ips := range after {
		if !slices.Equal(ips, before[k]) {
			want[k] = ips
		}
	}
	if len(got) != len(want) {
		t.Fatalf("changed peers: got %d, want %d", len(got), len(want))
	}
	for k, ips := range want {
		v, ok := got[k]
		if !ok || !reflect.DeepEqual(v, ips) {
			t.Fatalf("incorrect allowed-IP diff for %v: got %v, want %v", k, v, ips)
		}
	}
}

func TestRoutePrefsSnapshotTransitions(t *testing.T) {
	p1, p2 := peer1(), peer2()
	p2.Routes = []netip.Prefix{pfx("192.168.0.0/24"), pfx("0.0.0.0/0"), pfx("::/0")}
	p3 := peerView{ID: 3, Key: key.NewNode().Public(), SelfAddrs: []netip.Prefix{pfx("fd7a:115c:a1e0::3/128")}, Routes: []netip.Prefix{pfx("0.0.0.0/0"), pfx("::/0")}}
	prefs := []Prefs{{}, {RouteAll: true}, {ExitNodeSelected: true}, {ExitNodeID: 2, ExitNodeSelected: true}, {ExitNodeID: 3, ExitNodeSelected: true, RouteAll: true}}
	configs := []TailnetConfig{{}, {OneCGNAT: true}, {DisableIPv4: true}, {OneCGNAT: true, DisableIPv4: true}}
	for _, before := range prefs {
		for _, cfgBefore := range configs {
			for _, after := range prefs {
				for _, cfgAfter := range configs {
					rm := New(t.Logf)
					m := rm.Begin()
					m.upsertPeer(p1)
					m.upsertPeer(p2)
					m.upsertPeer(p3)
					m.SetExtraAllowedIPs(map[tailcfg.NodeID][]netip.Prefix{1: {pfx("100.64.0.1/32"), pfx("192.168.0.0/24")}})
					m.SetPrefs(before)
					m.SetTailnetConfig(cfgBefore)
					m.Commit()
					checkAllowedIPDiff(t, rm, func(m *Mutation) {
						m.SetPrefs(after)
						m.SetTailnetConfig(cfgAfter)
					})
					// Repeated setting changes, removal, key rotation and extra
					// prefixes in one transaction still compare against its start.
					checkAllowedIPDiff(t, rm, func(m *Mutation) {
						m.SetPrefs(before)
						rotated := p1
						rotated.Key = key.NewNode().Public()
						m.upsertPeer(rotated)
						m.RemovePeer(2)
						m.SetTailnetConfig(cfgBefore)
						m.SetExtraAllowedIPs(nil)
						m.SetPrefs(after)
						m.SetTailnetConfig(cfgAfter)
					})
				}
			}
		}
	}
}
