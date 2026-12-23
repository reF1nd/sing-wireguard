package wireguard

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-wireguard/internal/cookie"
	"github.com/sagernet/sing-wireguard/internal/noise"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/gaissmai/bart"
)

type Device[T any] struct {
	options    Options[T]
	identity   noise.Identity
	cookies    *cookie.Checker
	handshakes chan Datagram
	encryption chan *outboundBatch
	decryption chan *inboundBatch
	workers    sync.WaitGroup
	done       chan struct{}

	access      sync.Mutex
	running     bool
	closeOnce   sync.Once
	network     atomic.Pointer[network[T]]
	indexAccess sync.RWMutex
	indices     map[uint32]*Peer[T]
	staged      atomic.Int32
}

type network[T any] struct {
	peers      map[[32]byte]*Peer[T]
	order      []*Peer[T]
	routes     *bart.Table[*Peer[T]]
	generation uint64
}

func NewDevice[T any](options Options[T]) (*Device[T], error) {
	if options.PrivateKey == [32]byte{} {
		return nil, E.New("missing WireGuard private key")
	}
	if options.Workers < 0 {
		return nil, E.New("invalid WireGuard worker count: ", options.Workers)
	}
	identity := noise.NewIdentity(options.PrivateKey)
	clear(options.PrivateKey[:])
	d := &Device[T]{
		options:    options,
		identity:   identity,
		cookies:    cookie.NewChecker(identity.Public),
		handshakes: make(chan Datagram, 128),
		encryption: make(chan *outboundBatch, queueSize),
		decryption: make(chan *inboundBatch, queueSize),
		done:       make(chan struct{}),
		indices:    make(map[uint32]*Peer[T]),
	}
	d.network.Store(&network[T]{routes: new(bart.Table[*Peer[T]])})
	workers := options.Workers
	if workers == 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	for range workers {
		d.workers.Go(d.encrypt)
		d.workers.Go(d.decrypt)
	}
	d.workers.Go(d.runHandshakes)
	return d, nil
}

func (d *Device[T]) SetPeers(options []PeerOptions, configure func(index int, peer *Peer[T])) error {
	d.access.Lock()
	defer d.access.Unlock()
	previous := d.network.Load()
	next, err := d.prepareNetwork(previous, options)
	if err != nil {
		return err
	}
	for i, entry := range next.order {
		option := options[i]
		if previous == next {
			option.AllowedIPs = entry.options.AllowedIPs
		} else {
			option.AllowedIPs = slices.Clone(option.AllowedIPs)
			if d.options.NewPeer != nil && previous.peers[entry.publicKey] == nil {
				entry.state = d.options.NewPeer(entry)
			}
		}
		if configure != nil {
			configure(i, entry)
		}
		entry.configure(option, d.running)
	}
	if previous == next {
		return nil
	}
	stale := make(map[*Peer[T]]struct{})
	for prefix, owner := range previous.routes.All() {
		if current, _ := next.routes.LookupPrefix(prefix); current != owner {
			stale[owner] = struct{}{}
		}
	}
	for prefix, owner := range next.routes.All() {
		if prior, _ := previous.routes.LookupPrefix(prefix); prior != nil && prior != owner {
			stale[prior] = struct{}{}
		}
	}
	for entry := range stale {
		entry.access.Lock()
		entry.resetOutbound(next.generation)
		entry.access.Unlock()
	}
	d.network.Store(next)
	for _, entry := range previous.order {
		if next.peers[entry.publicKey] == nil {
			d.removePeer(entry)
		}
	}
	return nil
}

func (d *Device[T]) prepareNetwork(previous *network[T], options []PeerOptions) (*network[T], error) {
	if len(previous.order) == len(options) {
		unchanged := true
		for i, entry := range previous.order {
			option := options[i]
			if option.PublicKey != entry.publicKey || option.Endpoint == nil || !slices.Equal(option.AllowedIPs, entry.options.AllowedIPs) {
				unchanged = false
				break
			}
		}
		if unchanged {
			return previous, nil
		}
	}
	next := &network[T]{
		peers:      make(map[[32]byte]*Peer[T], len(options)),
		order:      make([]*Peer[T], len(options)),
		routes:     new(bart.Table[*Peer[T]]),
		generation: previous.generation + 1,
	}
	for i, option := range options {
		key := option.PublicKey
		if key == [32]byte{} || key == d.identity.Public {
			return nil, E.New("invalid public key for WireGuard peer ", i)
		}
		if _, exists := next.peers[key]; exists {
			return nil, E.New("duplicate WireGuard peer ", i)
		}
		if option.Endpoint == nil {
			return nil, E.New("missing endpoint for WireGuard peer ", i)
		}
		entry := previous.peers[key]
		if entry == nil {
			shared, err := d.identity.SharedSecret(key)
			if err != nil {
				return nil, E.Cause(err, "invalid public key for WireGuard peer ", i)
			}
			entry = &Peer[T]{device: d, publicKey: key, shared: shared, cookies: cookie.NewGenerator(key)}
			entry.space = sync.NewCond(&entry.access)
		}
		next.peers[key] = entry
		next.order[i] = entry
		for _, prefix := range option.AllowedIPs {
			next.routes.Insert(prefix, entry)
		}
	}
	return next, nil
}

func (d *Device[T]) removePeer(entry *Peer[T]) {
	entry.stop(true)
	if d.options.ClosePeer != nil {
		d.options.ClosePeer(entry.state)
	}
}

func (d *Device[T]) Peer(publicKey [32]byte) *Peer[T] {
	return d.network.Load().peers[publicKey]
}

func (d *Device[T]) MTU() int {
	return d.options.MTU
}

func (d *Device[T]) Lookup(address netip.Addr) *Peer[T] {
	peer, _ := d.network.Load().routes.Lookup(address)
	return peer
}

func (d *Device[T]) Start() {
	d.access.Lock()
	defer d.access.Unlock()
	d.running = true
	for _, peer := range d.network.Load().order {
		peer.start()
	}
}

func (d *Device[T]) Suspend() {
	d.access.Lock()
	defer d.access.Unlock()
	d.running = false
	next := *d.network.Load()
	next.generation++
	for _, peer := range next.order {
		peer.stop(false)
	}
	d.network.Store(&next)
	d.options.Logger.Debug("suspended WireGuard")
}

func (d *Device[T]) Refresh() {
	d.access.Lock()
	defer d.access.Unlock()
	now := time.Now()
	for _, peer := range d.network.Load().order {
		peer.access.Lock()
		if peer.current != nil {
			peer.timers.keepalive = now
			peer.schedule()
		}
		peer.access.Unlock()
	}
}

func (d *Device[T]) Close() error {
	d.closeOnce.Do(func() {
		d.access.Lock()
		previous := d.network.Swap(&network[T]{routes: new(bart.Table[*Peer[T]])})
		for _, peer := range previous.order {
			d.removePeer(peer)
		}
		d.access.Unlock()
		close(d.handshakes)
		close(d.encryption)
		close(d.decryption)
		d.workers.Wait()
		close(d.done)
		d.options.Logger.Debug("closed WireGuard")
	})
	return nil
}

func (d *Device[T]) Done() <-chan struct{} {
	return d.done
}

func (d *Device[T]) newIndex(peer *Peer[T]) uint32 {
	d.indexAccess.Lock()
	defer d.indexAccess.Unlock()
	var raw [4]byte
	for {
		rand.Read(raw[:])
		index := binary.LittleEndian.Uint32(raw[:])
		if d.indices[index] == nil {
			d.indices[index] = peer
			return index
		}
	}
}

func (d *Device[T]) deleteIndex(index uint32) {
	d.indexAccess.Lock()
	delete(d.indices, index)
	d.indexAccess.Unlock()
}

func (d *Device[T]) receiver(index uint32) *Peer[T] {
	d.indexAccess.RLock()
	defer d.indexAccess.RUnlock()
	return d.indices[index]
}
