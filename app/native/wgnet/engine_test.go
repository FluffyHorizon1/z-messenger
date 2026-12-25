package wgnet

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/websocket"

	"zmessenger/wgnet/internal/devexit"
)

func keypair(t *testing.T) (priv, pub string) {
	t.Helper()
	k := make([]byte, 32)
	rand.Read(k)
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(p)
}

func baseConfig(t *testing.T) map[string]any {
	priv, _ := keypair(t)
	_, spub := keypair(t)
	return map[string]any{
		"privateKey":      priv,
		"endpoint":        "127.0.0.1:51820",
		"serverPublicKey": spub,
		"clientAddresses": []string{"10.66.0.2/32"},
		"dns":             []string{"10.66.0.1"},
		"allowHosts":      []string{"Relay.Test."},
		"allowPorts":      []int{443},
	}
}

func parse(t *testing.T, m map[string]any) (*Config, error) {
	b, _ := json.Marshal(m)
	return ParseConfig(b)
}

func TestParseConfig(t *testing.T) {
	c, err := parse(t, baseConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.AllowHosts[0] != "relay.test" || c.MTU != 1280 || len(c.AllowedIPs) != 2 {
		t.Fatalf("defaults/normalisation wrong: %+v", c.AllowHosts)
	}
	bad := map[string]func(m map[string]any){
		"unknown field":     func(m map[string]any) { m["extra"] = 1 },
		"bad private key":   func(m map[string]any) { m["privateKey"] = "AAAA" },
		"bad server key":    func(m map[string]any) { m["serverPublicKey"] = "x" },
		"no port":           func(m map[string]any) { m["endpoint"] = "1.2.3.4" },
		"no dns":            func(m map[string]any) { m["dns"] = []string{} },
		"dns name":          func(m map[string]any) { m["dns"] = []string{"dns.test"} },
		"relayVia no port":  func(m map[string]any) { m["relayVia"] = "10.77.0.1" },
		"relayVia loopback": func(m map[string]any) { m["relayVia"] = "127.0.0.1:443" },
		"no allow hosts":    func(m map[string]any) { m["allowHosts"] = []string{} },
		"bad port":          func(m map[string]any) { m["allowPorts"] = []int{0} },
		"bad address":       func(m map[string]any) { m["clientAddresses"] = []string{"10.66.0.2"} },
		"tiny mtu":          func(m map[string]any) { m["mtu"] = 500 },
		"not json":          nil,
	}
	for name, mut := range bad {
		var err error
		if mut == nil {
			_, err = ParseConfig([]byte("{"))
		} else {
			m := baseConfig(t)
			mut(m)
			_, err = parse(t, m)
		}
		if !errors.Is(err, ErrBadConfig) {
			t.Errorf("%s: want bad_config, got %v", name, err)
		}
	}
}

func TestAllowOnlyRelay(t *testing.T) {
	c, _ := parse(t, baseConfig(t))
	cases := []struct {
		host string
		port int
		ok   bool
	}{
		{"relay.test", 443, true},
		{"RELAY.TEST", 443, true},
		{"relay.test.", 443, true},
		{"relay.test", 80, false},
		{"relay.test", 22, false},
		{"other.test", 443, false},
		{"relay.test.evil.example", 443, false},
		{"xrelay.test", 443, false},
		{"10.66.0.1", 443, false},
		{"", 443, false},
	}
	for _, tc := range cases {
		if got := c.Allowed(tc.host, tc.port); got != tc.ok {
			t.Errorf("Allowed(%q,%d)=%v want %v", tc.host, tc.port, got, tc.ok)
		}
	}
	for s, ok := range map[string]bool{
		"127.0.0.1": false, "::1": false, "0.0.0.0": false, "169.254.1.1": false,
		"fe80::1": false, "224.0.0.1": false, "10.0.0.1": false, "192.168.1.5": false,
		"fd00::1": false, "104.16.0.1": true, "2606:4700::1": true, "::ffff:127.0.0.1": false,
	} {
		if got := c.TargetAddrOK(netip.MustParseAddr(s)); got != ok {
			t.Errorf("TargetAddrOK(%s)=%v want %v", s, got, ok)
		}
	}
	c.AllowPrivateTargets = true
	if !c.TargetAddrOK(netip.MustParseAddr("10.0.0.1")) || c.TargetAddrOK(netip.MustParseAddr("127.0.0.1")) {
		t.Error("allowPrivateTargets must open RFC 1918 but never loopback")
	}
}

// fakeDialer: "relay.test" resolves to 104.16.0.1 (echo), "loop.test" to
// 127.0.0.1; dials are recorded.
type fakeDialer struct{ dialed []string }

func (f *fakeDialer) LookupContextHost(_ context.Context, h string) ([]string, error) {
	switch h {
	case "relay.test":
		return []string{"104.16.0.1"}, nil
	case "loop.test":
		return []string{"127.0.0.1"}, nil
	}
	return nil, errors.New("nxdomain")
}

func (f *fakeDialer) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	f.dialed = append(f.dialed, addr)
	a, b := net.Pipe()
	go func() { io.Copy(b, b); b.Close() }()
	return a, nil
}

func roundTrip(t *testing.T, p *Proxy, req string) (int, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, req)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, c, br
}

func TestProxyAuthAndAllowlist(t *testing.T) {
	m := baseConfig(t)
	m["allowHosts"] = []string{"relay.test", "loop.test"}
	c, _ := parse(t, m)
	d := &fakeDialer{}
	p, err := NewProxy(c, d)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if a := p.ln.Addr().(*net.TCPAddr); !a.IP.IsLoopback() {
		t.Fatalf("proxy must bind loopback, got %v", a)
	}
	if len(p.Token()) != 64 {
		t.Fatal("token must be 32 random bytes")
	}
	auth := func(user, tok string) string {
		return "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+tok)) + "\r\n"
	}
	good := auth("z", p.Token())
	cases := []struct {
		name, req string
		want      int
	}{
		{"no auth", "CONNECT relay.test:443 HTTP/1.1\r\nHost: relay.test:443\r\n\r\n", 407},
		{"wrong token", "CONNECT relay.test:443 HTTP/1.1\r\nHost: relay.test:443\r\n" + auth("z", strings.Repeat("0", 64)) + "\r\n", 407},
		{"wrong user", "CONNECT relay.test:443 HTTP/1.1\r\nHost: relay.test:443\r\n" + auth("x", p.Token()) + "\r\n", 407},
		{"plain GET", "GET http://relay.test/ HTTP/1.1\r\nHost: relay.test\r\n" + good + "\r\n", 405},
		{"other host", "CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n" + good + "\r\n", 403},
		{"other port", "CONNECT relay.test:22 HTTP/1.1\r\nHost: relay.test:22\r\n" + good + "\r\n", 403},
		{"ip literal", "CONNECT 104.16.0.1:443 HTTP/1.1\r\nHost: 104.16.0.1:443\r\n" + good + "\r\n", 403},
		{"resolves to loopback", "CONNECT loop.test:443 HTTP/1.1\r\nHost: loop.test:443\r\n" + good + "\r\n", 403},
	}
	for _, tc := range cases {
		code, conn, _ := roundTrip(t, p, tc.req)
		conn.Close()
		if code != tc.want {
			t.Errorf("%s: got %d want %d", tc.name, code, tc.want)
		}
	}
	if len(d.dialed) != 0 {
		t.Fatalf("refused requests must not dial: %v", d.dialed)
	}
	code, conn, br := roundTrip(t, p, "CONNECT relay.test:443 HTTP/1.1\r\nHost: relay.test:443\r\n"+good+"\r\n")
	defer conn.Close()
	if code != 200 {
		t.Fatalf("allowed CONNECT: %d", code)
	}
	io.WriteString(conn, "ping\n")
	line, _ := br.ReadString('\n')
	if line != "ping\n" || len(d.dialed) != 1 || d.dialed[0] != "104.16.0.1:443" {
		t.Fatalf("pipe: %q dialed=%v", line, d.dialed)
	}
}

func TestRelayViaPinsTheDial(t *testing.T) {
	m := baseConfig(t)
	m["dns"] = []string{}
	m["relayVia"] = "10.77.0.1:443"
	c, err := parse(t, m)
	if err != nil {
		t.Fatal("relayVia without DNS must be valid: ", err)
	}
	d := &fakeDialer{}
	p, _ := NewProxy(c, d)
	defer p.Close()
	good := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("z:"+p.Token())) + "\r\n"
	code, conn, _ := roundTrip(t, p, "CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n"+good+"\r\n")
	conn.Close()
	if code != 403 || len(d.dialed) != 0 {
		t.Fatalf("allowlist must still apply with relayVia: %d %v", code, d.dialed)
	}
	code, conn, _ = roundTrip(t, p, "CONNECT relay.test:443 HTTP/1.1\r\nHost: relay.test:443\r\n"+good+"\r\n")
	conn.Close()
	if code != 200 || len(d.dialed) != 1 || d.dialed[0] != "10.77.0.1:443" {
		t.Fatalf("relayVia dial: %d %v", code, d.dialed)
	}
}

func freeUDPPort(t *testing.T) int {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// End to end: engine -> WireGuard -> userspace exit -> TLS WebSocket relay.
func TestEndToEnd(t *testing.T) {
	cpriv, cpub := keypair(t)
	spriv, spub := keypair(t)
	port := freeUDPPort(t)
	x, err := devexit.Start(devexit.Options{
		PrivateKey: spriv, PeerPublicKey: cpub, ListenPort: port,
		Address: netip.MustParseAddr("10.66.0.1"), PeerAllowed: "10.66.0.2/32",
		Names: []string{"relay.test", "other.test"}, OtherPort: 8443,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	m := map[string]any{
		"privateKey": cpriv, "endpoint": fmt.Sprintf("127.0.0.1:%d", port),
		"serverPublicKey": spub, "clientAddresses": []string{"10.66.0.2/32"},
		"dns": []string{"10.66.0.1"}, "persistentKeepalive": 25,
		"allowHosts": []string{"relay.test"}, "allowPorts": []int{443},
		"allowPrivateTargets": true,
	}
	cfg, err := parse(t, m)
	if err != nil {
		t.Fatal(err)
	}
	e, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Stop()

	deadline := time.Now().Add(10 * time.Second)
	for e.LastHandshake().IsZero() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if e.LastHandshake().IsZero() {
		t.Fatal("no handshake")
	}

	good := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("z:"+e.Token())) + "\r\n"
	code, conn, br := roundTrip(t, e.Proxy(), "CONNECT relay.test:443 HTTP/1.1\r\nHost: relay.test:443\r\n"+good+"\r\n")
	if code != 200 {
		t.Fatalf("CONNECT relay: %d", code)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(x.CACert)
	tc := tls.Client(&bufConn{conn, br}, &tls.Config{ServerName: "relay.test", RootCAs: pool})
	wcfg, _ := websocket.NewConfig("wss://relay.test/", "https://relay.test/")
	ws, err := websocket.NewClient(wcfg, tc)
	if err != nil {
		t.Fatal("websocket over tunnel: ", err)
	}
	websocket.Message.Send(ws, "hello relay")
	var echo string
	if err := websocket.Message.Receive(ws, &echo); err != nil || echo != "hello relay" {
		t.Fatalf("echo %q %v", echo, err)
	}
	ws.Close()

	// TLS still validates the real host name: a certificate for relay.test
	// must not pass for another name.
	code, conn2, br2 := roundTrip(t, e.Proxy(), "CONNECT relay.test:443 HTTP/1.1\r\nHost: relay.test:443\r\n"+good+"\r\n")
	if code != 200 {
		t.Fatal(code)
	}
	bad := tls.Client(&bufConn{conn2, br2}, &tls.Config{ServerName: "www.zmessengers.com", RootCAs: pool})
	if err := bad.Handshake(); err == nil {
		t.Fatal("certificate for relay.test accepted for another name")
	}
	conn2.Close()

	// Refused inside the tunnel even though the exit would serve them.
	for _, target := range []string{"other.test:443", "relay.test:8443", "10.66.0.1:443"} {
		code, c, _ := roundTrip(t, e.Proxy(), "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n"+good+"\r\n")
		c.Close()
		if code != 403 {
			t.Errorf("CONNECT %s: got %d want 403", target, code)
		}
	}
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func TestDefaultMTUMatchesExit(t *testing.T) {
	c, err := parse(t, baseConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.MTU != 1280 {
		t.Fatalf("default MTU = %d, want 1280 to match the exit (wg-z)", c.MTU)
	}
	// An explicit MTU is still honoured.
	m := baseConfig(t)
	m["mtu"] = 1420
	c, err = parse(t, m)
	if err != nil {
		t.Fatal(err)
	}
	if c.MTU != 1420 {
		t.Fatalf("explicit MTU = %d, want 1420", c.MTU)
	}
}
