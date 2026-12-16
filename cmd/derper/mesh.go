// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"sync"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
	"tailscale.com/util/set"
)

// meshPeer is a normalized peer entry parsed from --mesh-with or
// --mesh-with-file. host is the TLS/HTTP hostname and dialHost is the
// address dialed when connecting (equal to host when no "/dialHost"
// suffix was given).
type meshPeer struct {
	host     string
	dialHost string
}

func (p meshPeer) String() string {
	if p.dialHost != p.host {
		return p.host + "/" + p.dialHost
	}
	return p.host
}

func compareMeshPeer(a, b meshPeer) int {
	if c := cmp.Compare(a.host, b.host); c != 0 {
		return c
	}
	return cmp.Compare(a.dialHost, b.dialHost)
}

func formatMeshPeers(peers []meshPeer) string {
	if len(peers) == 0 {
		return ""
	}
	sorted := slices.Clone(peers)
	slices.SortFunc(sorted, compareMeshPeer)
	strs := make([]string, len(sorted))
	for i, p := range sorted {
		strs[i] = p.String()
	}
	return strings.Join(strs, ", ")
}

// activeMeshPeer tracks a running RunWatchConnectionLoop goroutine and its
// underlying client for one meshPeer.
type activeMeshPeer struct {
	peer   meshPeer
	client *derphttp.Client
	cancel context.CancelFunc
	done   chan struct{}
}

// meshManager manages the set of active outbound mesh connections for a
// derpserver.Server and supports live reconciliation without disturbing
// unchanged peer connections.
type meshManager struct {
	ctx  context.Context
	s    *derpserver.Server
	logf logger.Logf

	// newClient creates the derphttp.Client for a peer. Set to defaultNewClient
	// by newMeshManager and may be overridden in tests.
	newClient func(peer meshPeer, logf logger.Logf) (*derphttp.Client, error)

	// mu guards the following fields.
	mu     sync.Mutex
	closed bool
	active map[meshPeer]*activeMeshPeer
}

func newMeshManager(ctx context.Context, s *derpserver.Server, logf logger.Logf) *meshManager {
	mm := &meshManager{
		ctx:    ctx,
		s:      s,
		logf:   logf,
		active: make(map[meshPeer]*activeMeshPeer),
	}
	mm.newClient = mm.defaultNewClient
	return mm
}

func startMesh(ctx context.Context, s *derpserver.Server, meshWithFlag, meshWithFileFlag string) (*meshManager, error) {
	if meshWithFlag != "" && meshWithFileFlag != "" {
		return nil, errors.New("--mesh-with and --mesh-with-file are mutually exclusive")
	}
	mm := newMeshManager(ctx, s, log.Printf)
	if meshWithFlag == "" && meshWithFileFlag == "" {
		return mm, nil
	}
	if !s.HasMeshKey() {
		if meshWithFileFlag != "" {
			return nil, errors.New("--mesh-with-file requires --mesh-psk-file or --secrets-url")
		}
		return nil, errors.New("--mesh-with requires --mesh-psk-file or --secrets-url")
	}

	var peers []meshPeer
	var err error
	switch {
	case meshWithFileFlag != "":
		peers, err = parseMeshWithFile(meshWithFileFlag)
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("derper: mesh-with file %q does not exist yet; starting with no mesh peers (will reload on SIGHUP)", meshWithFileFlag)
			return mm, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading --mesh-with-file %q: %w", meshWithFileFlag, err)
		}
	case meshWithFlag != "":
		peers, err = parseMeshWith(meshWithFlag)
		if err != nil {
			return nil, err
		}
	}
	if err := mm.Reconcile(peers); err != nil {
		return nil, err
	}
	return mm, nil
}

func parseMeshPeer(hostTuple string) (meshPeer, error) {
	hostParts := strings.Split(hostTuple, "/")
	if len(hostParts) > 2 {
		return meshPeer{}, fmt.Errorf("too many components in host tuple %q", hostTuple)
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostParts[0])), ".")
	if host == "" {
		return meshPeer{}, fmt.Errorf("empty host in tuple %q", hostTuple)
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return meshPeer{}, fmt.Errorf("invalid whitespace in host %q", host)
	}
	dialHost := host
	if len(hostParts) == 2 {
		dialHost = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostParts[1])), ".")
		if dialHost == "" {
			return meshPeer{}, fmt.Errorf("empty dial host in tuple %q", hostTuple)
		}
		if strings.ContainsAny(dialHost, " \t\r\n") {
			return meshPeer{}, fmt.Errorf("invalid whitespace in dial host %q", dialHost)
		}
	}
	return meshPeer{host: host, dialHost: dialHost}, nil
}

// parseMeshWith parses a comma- and/or newline-separated list of mesh peer
// tuples ("host" or "host/dialHost"). Blank lines and '#' comments are ignored.
// Hostnames are normalized to lowercase without a trailing dot.
func parseMeshWith(s string) ([]meshPeer, error) {
	var peers []meshPeer
	seenHost := make(map[string]string)
	for line := range strings.SplitSeq(s, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for raw := range strings.SplitSeq(line, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			p, err := parseMeshPeer(raw)
			if err != nil {
				return nil, err
			}
			if prevDial, dup := seenHost[p.host]; dup {
				if prevDial != p.dialHost {
					return nil, fmt.Errorf("conflicting dial hosts for %q: %q and %q", p.host, prevDial, p.dialHost)
				}
				continue
			}
			seenHost[p.host] = p.dialHost
			peers = append(peers, p)
		}
	}
	return peers, nil
}

func parseMeshWithFile(path string) ([]meshPeer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseMeshWith(string(b))
}

func (m *meshManager) defaultNewClient(peer meshPeer, logf logger.Logf) (*derphttp.Client, error) {
	netMon := netmon.NewStatic() // good enough for cmd/derper; no need for netns fanciness
	c, err := derphttp.NewClient(m.s.PrivateKey(), "https://"+peer.host+"/derp", logf, netMon)
	if err != nil {
		return nil, err
	}
	c.MeshKey = m.s.MeshKey()
	c.WatchConnectionChanges = true

	logf("will dial %q for %q", peer.dialHost, peer.host)
	if peer.dialHost != peer.host {
		var d net.Dialer
		c.SetURLDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				logf("failed to split %q: %v", addr, err)
				return nil, err
			}
			dialAddr := net.JoinHostPort(peer.dialHost, port)
			logf("dialing %q instead of %q", dialAddr, addr)
			return d.DialContext(ctx, network, dialAddr)
		})
	}
	return c, nil
}

// ReloadFile reads path and reconciles the active mesh peers to match it.
// On read or parse error, existing active mesh peers are left untouched.
func (m *meshManager) ReloadFile(path string) error {
	peers, err := parseMeshWithFile(path)
	if err != nil {
		return err
	}
	return m.Reconcile(peers)
}

type reconcileResult struct {
	toStop   []*activeMeshPeer
	oldPeers []meshPeer
	newPeers []meshPeer
	added    int
	removed  int
}

// Reconcile updates the active mesh peer watchers to match peers.
// Unchanged peers keep their existing connections; added peers are started in
// slice order; removed peers are closed and waited for to clear their packet
// forwarders.
func (m *meshManager) Reconcile(peers []meshPeer) error {
	if len(peers) > 0 && !m.s.HasMeshKey() {
		return errors.New("meshing requires --mesh-psk-file or --secrets-url")
	}

	res, err := m.reconcileLocked(peers)
	if err != nil {
		return err
	}

	for _, ap := range res.toStop {
		m.logf("derper: removing mesh peer %q (dial %q)", ap.peer.host, ap.peer.dialHost)
		ap.cancel()
		ap.client.Close()
	}
	for _, ap := range res.toStop {
		<-ap.done
	}
	m.logf("derper: mesh reconciled (added=%d removed=%d): old=[%s] new=[%s]",
		res.added, res.removed, formatMeshPeers(res.oldPeers), formatMeshPeers(res.newPeers))
	return nil
}

func (m *meshManager) reconcileLocked(peers []meshPeer) (reconcileResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return reconcileResult{}, errors.New("mesh manager is closed")
	}

	oldPeers := make([]meshPeer, 0, len(m.active))
	for p := range m.active {
		oldPeers = append(oldPeers, p)
	}

	want := set.SetOf(peers)

	// Build all new clients in slice order before mutating active state so any
	// error leaves existing peers undisturbed.
	type pendingPeer struct {
		peer   meshPeer
		client *derphttp.Client
		logf   logger.Logf
	}
	var toAdd []pendingPeer
	added := make(set.Set[meshPeer], len(peers))
	for _, p := range peers {
		if _, exists := m.active[p]; exists || added.Contains(p) {
			continue
		}
		peerLogf := logger.WithPrefix(m.logf, fmt.Sprintf("mesh(%q): ", p.host))
		c, err := m.newClient(p, peerLogf)
		if err != nil {
			for _, pp := range toAdd {
				pp.client.Close()
			}
			return reconcileResult{}, err
		}
		added.Add(p)
		toAdd = append(toAdd, pendingPeer{peer: p, client: c, logf: peerLogf})
	}

	var toStop []*activeMeshPeer
	for p, ap := range m.active {
		if !want.Contains(p) {
			toStop = append(toStop, ap)
			delete(m.active, p)
		}
	}
	slices.SortFunc(toStop, func(a, b *activeMeshPeer) int {
		return compareMeshPeer(a.peer, b.peer)
	})

	for _, pp := range toAdd {
		peerCtx, cancel := context.WithCancel(m.ctx)
		done := make(chan struct{})
		add := func(msg derp.PeerPresentMessage) { m.s.AddPacketForwarder(msg.Key, pp.client) }
		remove := func(msg derp.PeerGoneMessage) { m.s.RemovePacketForwarder(msg.Peer, pp.client) }
		m.active[pp.peer] = &activeMeshPeer{
			peer:   pp.peer,
			client: pp.client,
			cancel: cancel,
			done:   done,
		}
		m.logf("derper: adding mesh peer %q (dial %q)", pp.peer.host, pp.peer.dialHost)
		go func() {
			defer close(done)
			pp.client.RunWatchConnectionLoop(peerCtx, m.s.PublicKey(), pp.logf, add, remove, nil)
		}()
	}

	newPeers := make([]meshPeer, 0, len(m.active))
	for p := range m.active {
		newPeers = append(newPeers, p)
	}

	return reconcileResult{
		toStop:   toStop,
		oldPeers: oldPeers,
		newPeers: newPeers,
		added:    len(toAdd),
		removed:  len(toStop),
	}, nil
}

// Close stops all active mesh peer watchers and waits for them to exit.
func (m *meshManager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	toStop := make([]*activeMeshPeer, 0, len(m.active))
	for _, ap := range m.active {
		toStop = append(toStop, ap)
	}
	clear(m.active)
	m.mu.Unlock()

	for _, ap := range toStop {
		ap.cancel()
		ap.client.Close()
	}
	for _, ap := range toStop {
		<-ap.done
	}
}
