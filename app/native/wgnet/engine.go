// Package wgnet is Z's in-app WireGuard exit engine: a userspace
// WireGuard device (wireguard-go on gVisor netstack, no TUN, no VpnService,
// no root) plus a loopback-only HTTP CONNECT proxy through which the app
// dials its relay.
//
// The proxy is deliberately narrow:
//   - it listens on 127.0.0.1 only, on a random port;
//   - every request must carry this session's random token
//     (Proxy-Authorization: Basic base64("z:" + token)), so other local
//     apps cannot use it;
//   - it only CONNECTs, and only to the configured relay host(s) and
//     port(s), resolved through the tunnel's DNS. Anything else is refused.
//
// TLS is not touched: the app runs TLS to the relay host inside the
// CONNECT tunnel and validates the relay's certificate as it always does.
// Nothing here logs traffic, addresses or keys.
package wgnet

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Config is what the app hands the engine (JSON). PrivateKey is the
// device's WG key; it is used for the device and never logged or echoed.
type Config struct {
	PrivateKey          string   `json:"privateKey"`
	Endpoint            string   `json:"endpoint"`
	ServerPublicKey     string   `json:"serverPublicKey"`
	ClientAddresses     []string `json:"clientAddresses"`
	DNS                 []string `json:"dns"`
	AllowedIPs          []string `json:"allowedIps"`
	PersistentKeepalive int      `json:"persistentKeepalive"`
	MTU                 int      `json:"mtu"`
	// AllowHosts: the only destinations the proxy will CONNECT to.
	AllowHosts []string `json:"allowHosts"`
	AllowPorts []int    `json:"allowPorts"`
	// AllowPrivateTargets lets the relay resolve to an RFC 1918 / ULA
	// address (LAN testing only). Loopback, link-local, multicast and
	// unspecified addresses are refused regardless.
	AllowPrivateTargets bool `json:"allowPrivateTargets"`
	// RelayVia, when set (ip:port inside the tunnel), is where every allowed
	// CONNECT is dialled instead of resolving the relay host: the exit's
	// hostname-pinned forwarder (docs/dev/wireguard-exit.md). The host and
	// port allowlist still applies, and TLS still names the relay host.
	RelayVia string `json:"relayVia"`
	relayVia netip.AddrPort
}

// Error codes returned to the app. Deliberately coarse: no details that
// could carry key material or addresses.
var (
	ErrBadConfig = errors.New("bad_config")
	ErrEndpoint  = errors.New("endpoint")
	ErrDevice    = errors.New("device")
	ErrProxy     = errors.New("proxy")
)

// ParseConfig decodes and validates the engine config.
func ParseConfig(raw []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, ErrBadConfig
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func keyHex(b64 string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		return "", false
	}
	return hex.EncodeToString(b), true
}

func (c *Config) validate() error {
	if _, ok := keyHex(c.PrivateKey); !ok {
		return ErrBadConfig
	}
	if _, ok := keyHex(c.ServerPublicKey); !ok {
		return ErrBadConfig
	}
	if _, _, err := net.SplitHostPort(c.Endpoint); err != nil {
		return ErrBadConfig
	}
	if c.RelayVia != "" {
		ap, err := netip.ParseAddrPort(c.RelayVia)
		if err != nil || ap.Port() == 0 || ap.Addr().IsLoopback() || ap.Addr().IsUnspecified() {
			return ErrBadConfig
		}
		c.relayVia = ap
	}
	// A resolver is needed only when the relay host is resolved in-tunnel.
	if len(c.ClientAddresses) == 0 || len(c.AllowHosts) == 0 ||
		(len(c.DNS) == 0 && c.RelayVia == "") {
		return ErrBadConfig
	}
	for _, a := range c.ClientAddresses {
		if _, err := netip.ParsePrefix(a); err != nil {
			return ErrBadConfig
		}
	}
	for _, d := range c.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			return ErrBadConfig
		}
	}
	if len(c.AllowedIPs) == 0 {
		c.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	for _, a := range c.AllowedIPs {
		if _, err := netip.ParsePrefix(a); err != nil {
			return ErrBadConfig
		}
	}
	if len(c.AllowPorts) == 0 {
		c.AllowPorts = []int{443}
	}
	for _, p := range c.AllowPorts {
		if p < 1 || p > 65535 {
			return ErrBadConfig
		}
	}
	for i, h := range c.AllowHosts {
		h = normHost(h)
		if h == "" {
			return ErrBadConfig
		}
		c.AllowHosts[i] = h
	}
	if c.PersistentKeepalive < 0 || c.PersistentKeepalive > 65535 {
		return ErrBadConfig
	}
	if c.MTU == 0 {
		// 1280, the same as the exit (wg-z, WGZ_MTU=1280). At 1420 full-size
		// packets were lost when the phone reached the exit through another
		// tunnel or a PPPoE/mobile link (24 Dec 2026).
		c.MTU = 1280
	}
	if c.MTU < 1280 || c.MTU > 1500 {
		return ErrBadConfig
	}
	return nil
}

func normHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	return h
}

// Allowed reports whether host:port may be CONNECTed to.
func (c *Config) Allowed(host string, port int) bool {
	h := normHost(host)
	okHost := false
	for _, a := range c.AllowHosts {
		if subtle.ConstantTimeCompare([]byte(a), []byte(h)) == 1 {
			okHost = true
		}
	}
	if !okHost {
		return false
	}
	for _, p := range c.AllowPorts {
		if p == port {
			return true
		}
	}
	return false
}

// TargetAddrOK refuses addresses the relay must never resolve to.
func (c *Config) TargetAddrOK(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	if a.IsPrivate() && !c.AllowPrivateTargets {
		return false
	}
	return true
}

// Dialer is the tunnel side; *netstack.Net satisfies it, tests fake it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	LookupContextHost(ctx context.Context, host string) ([]string, error)
}

// Engine is one running tunnel + proxy.
type Engine struct {
	cfg   *Config
	dev   *device.Device
	proxy *Proxy
}

// Start brings up the WireGuard device and the proxy. It does not wait
// for a handshake; the app polls LastHandshake.
func Start(cfg *Config) (*Engine, error) {
	host, portText, _ := net.SplitHostPort(cfg.Endpoint)
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, ErrEndpoint
	}
	ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, ErrEndpoint
	}
	endpoint := netip.AddrPortFrom(ips[0].Unmap(), uint16(port))

	var local, dns []netip.Addr
	for _, a := range cfg.ClientAddresses {
		local = append(local, netip.MustParsePrefix(a).Addr())
	}
	for _, d := range cfg.DNS {
		dns = append(dns, netip.MustParseAddr(d))
	}
	tun, tnet, err := netstack.CreateNetTUN(local, dns, cfg.MTU)
	if err != nil {
		return nil, ErrDevice
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	priv, _ := keyHex(cfg.PrivateKey)
	pub, _ := keyHex(cfg.ServerPublicKey)
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\npublic_key=%s\nendpoint=%s\n", priv, pub, endpoint)
	if cfg.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", cfg.PersistentKeepalive)
	}
	for _, a := range cfg.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", a)
	}
	if err := dev.IpcSet(b.String()); err != nil {
		dev.Close()
		return nil, ErrDevice
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, ErrDevice
	}
	p, err := NewProxy(cfg, tnet)
	if err != nil {
		dev.Close()
		return nil, ErrProxy
	}
	return &Engine{cfg: cfg, dev: dev, proxy: p}, nil
}

func (e *Engine) Port() int     { return e.proxy.Port() }
func (e *Engine) Token() string { return e.proxy.Token() }
func (e *Engine) Proxy() *Proxy { return e.proxy }

// LastHandshake returns the latest handshake with the exit; zero if none.
func (e *Engine) LastHandshake() time.Time {
	s, err := e.dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	var sec, nsec int64
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(l, "last_handshake_time_sec="); ok {
			sec, _ = strconv.ParseInt(v, 10, 64)
		}
		if v, ok := strings.CutPrefix(l, "last_handshake_time_nsec="); ok {
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if sec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}

func (e *Engine) Stop() {
	e.proxy.Close()
	e.dev.Close()
}

// Proxy is the loopback CONNECT proxy.
type Proxy struct {
	cfg    *Config
	dial   Dialer
	ln     net.Listener
	token  string
	auth   []byte
	wg     sync.WaitGroup
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	// sem bounds the connections that passed the token check; only those
	// ever hold one of its slots.
	sem chan struct{}
	// pending: connections still sending their request, with when they
	// were accepted. At most maxPending; the oldest is closed for a new one.
	pending map[net.Conn]time.Time
}

const (
	// maxConns bounds authenticated tunnels at once.
	maxConns = 32
	// maxPending bounds connections that have not sent a valid request yet.
	maxPending = 64
	// minPendingAge: a waiting connection younger than this is never closed
	// to make room. When all are younger, new connections wait in the
	// listen queue (accepted as soon as one finishes) instead of being
	// dropped.
	minPendingAge = 250 * time.Millisecond
	// requestTimeout is how long a new connection has to send its whole
	// CONNECT request, token included. Z sends it at once.
	requestTimeout = time.Second
	// maxRequestBytes caps the request line and headers.
	maxRequestBytes = 4096
)

// NewProxy listens on 127.0.0.1:0 with a fresh 32-byte random token.
func NewProxy(cfg *Config, d Dialer) (*Proxy, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	tok := hex.EncodeToString(raw)
	p := &Proxy{
		cfg:     cfg,
		dial:    d,
		ln:      ln,
		token:   tok,
		auth:    []byte("Basic " + base64.StdEncoding.EncodeToString([]byte("z:"+tok))),
		conns:   map[net.Conn]struct{}{},
		sem:     make(chan struct{}, maxConns),
		pending: map[net.Conn]time.Time{},
	}
	p.wg.Add(1)
	go p.serve()
	return p, nil
}

func (p *Proxy) Port() int     { return p.ln.Addr().(*net.TCPAddr).Port }
func (p *Proxy) Token() string { return p.token }

func (p *Proxy) Close() {
	p.mu.Lock()
	p.closed = true
	for c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
	p.ln.Close()
	p.wg.Wait()
}

func (p *Proxy) track(c net.Conn, add bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if add {
		if p.closed {
			return false
		}
		p.conns[c] = struct{}{}
	} else {
		delete(p.conns, c)
	}
	return true
}

// room waits until a new connection can be taken in as pending. When
// maxPending are already waiting, the oldest one is closed if it has waited
// at least minPendingAge; otherwise this waits, and new connections stay in
// the listen queue, which a connection that sends its request promptly
// gets through. False once the proxy is closed.
func (p *Proxy) room() bool {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return false
		}
		if len(p.pending) < maxPending {
			p.mu.Unlock()
			return true
		}
		var oldest net.Conn
		var at time.Time
		for pc, t := range p.pending {
			if oldest == nil || t.Before(at) {
				oldest, at = pc, t
			}
		}
		if time.Since(at) >= minPendingAge {
			oldest.Close()
			delete(p.pending, oldest)
			p.mu.Unlock()
			return true
		}
		p.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
}

// admit tracks a new connection as pending. Only the accept loop adds
// pending connections, after room, so there is space for it.
func (p *Proxy) admit(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.pending[c] = time.Now()
	p.conns[c] = struct{}{}
	return true
}

// promote moves an authenticated connection out of pending and into one
// of the maxConns slots. False when all of those are taken.
func (p *Proxy) promote(c net.Conn) bool {
	p.mu.Lock()
	delete(p.pending, c)
	p.mu.Unlock()
	select {
	case p.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (p *Proxy) drop(c net.Conn) {
	p.mu.Lock()
	delete(p.pending, c)
	delete(p.conns, c)
	p.mu.Unlock()
}

// pendingCount is for tests.
func (p *Proxy) pendingCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pending)
}

func (p *Proxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		// Make room only once a new connection has actually arrived: doing it
		// before Accept would close the oldest waiting connection with no
		// replacement in sight.
		if !p.room() {
			c.Close()
			return
		}
		if !p.admit(c) {
			c.Close()
			continue
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(c)
		}()
	}
}

func reply(c net.Conn, status string, extra string) {
	io.WriteString(c, "HTTP/1.1 "+status+"\r\n"+extra+"Content-Length: 0\r\nConnection: close\r\n\r\n")
}

func (p *Proxy) handle(c net.Conn) {
	defer p.drop(c)
	defer c.Close()
	c.SetDeadline(time.Now().Add(requestTimeout))
	// Only the request is read through the limit; after it, the tunnel
	// reads c directly.
	br := bufio.NewReaderSize(&io.LimitedReader{R: c, N: maxRequestBytes}, maxRequestBytes)
	req, err := http.ReadRequest(br)
	if err != nil {
		reply(c, "400 Bad Request", "")
		return
	}
	got := []byte(req.Header.Get("Proxy-Authorization"))
	if subtle.ConstantTimeCompare(got, p.auth) != 1 {
		reply(c, "407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"z\"\r\n")
		return
	}
	if !p.promote(c) {
		reply(c, "503 Service Unavailable", "")
		return
	}
	defer func() { <-p.sem }()
	c.SetDeadline(time.Time{})
	if req.Method != http.MethodConnect {
		reply(c, "405 Method Not Allowed", "")
		return
	}
	host, portText, err := net.SplitHostPort(req.Host)
	port, perr := strconv.Atoi(portText)
	if err != nil || perr != nil || !p.cfg.Allowed(host, port) {
		reply(c, "403 Forbidden", "")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialTo := p.cfg.relayVia
	if !dialTo.IsValid() {
		target, ok := p.resolve(ctx, host)
		if !ok {
			reply(c, "403 Forbidden", "")
			return
		}
		dialTo = netip.AddrPortFrom(target, uint16(port))
	}
	up, err := p.dial.DialContext(ctx, "tcp", dialTo.String())
	if err != nil {
		reply(c, "502 Bad Gateway", "")
		return
	}
	defer up.Close()
	if !p.track(up, true) {
		return
	}
	defer p.track(up, false)
	io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	done := make(chan struct{}, 2)
	go func() {
		if n := br.Buffered(); n > 0 {
			b, _ := br.Peek(n)
			up.Write(b)
			br.Discard(n)
		}
		io.Copy(up, c)
		closeWrite(up)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(c, up)
		closeWrite(c)
		done <- struct{}{}
	}()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		c.Close()
	}
}

// resolve: an allowed IP literal stands for itself; a name is resolved
// through the tunnel's DNS. Only acceptable addresses are used.
func (p *Proxy) resolve(ctx context.Context, host string) (netip.Addr, bool) {
	h := normHost(host)
	if a, err := netip.ParseAddr(h); err == nil {
		return a, p.cfg.TargetAddrOK(a)
	}
	addrs, err := p.dial.LookupContextHost(ctx, h)
	if err != nil {
		return netip.Addr{}, false
	}
	for _, s := range addrs {
		if a, err := netip.ParseAddr(s); err == nil && p.cfg.TargetAddrOK(a) {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}
