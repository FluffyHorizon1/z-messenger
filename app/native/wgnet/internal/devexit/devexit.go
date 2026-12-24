// Package devexit is a userspace stand-in for the exit, for tests and local
// demos only: a wireguard-go peer on netstack with, inside its tunnel
// address, a tiny DNS responder and a TLS WebSocket echo "relay". It needs
// no root and no TUN. It is not the production exit (see
// docs/dev/wireguard-exit.md).
package devexit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/websocket"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type Options struct {
	PrivateKey    string // exit's WG private key, base64
	PeerPublicKey string // the client's WG public key, base64
	ListenPort    int    // UDP, on all host addresses
	Address       netip.Addr
	PeerAllowed   string // e.g. 10.66.0.2/32
	// Names the DNS responder answers with Address. Anything else: NXDOMAIN.
	Names []string
	// Extra TCP port that just accepts and closes (to show port refusal).
	OtherPort int
}

type Exit struct {
	dev     *device.Device
	tnet    *netstack.Net
	CACert  []byte // PEM of the self-signed relay certificate
	closers []io.Closer
}

func hexKey(b64 string) string {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		panic("bad key")
	}
	return hex.EncodeToString(b)
}

func Start(o Options) (*Exit, error) {
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{o.Address}, nil, 1420)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s\n",
		hexKey(o.PrivateKey), o.ListenPort, hexKey(o.PeerPublicKey), o.PeerAllowed)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	x := &Exit{dev: dev, tnet: tnet}

	// DNS on <Address>:53/udp.
	pc, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(o.Address, 53))
	if err != nil {
		x.Close()
		return nil, err
	}
	x.closers = append(x.closers, pc)
	go serveDNS(pc, o.Address, o.Names)

	// TLS WebSocket echo on <Address>:443, cert for every name.
	certPEM, cert, err := selfSigned(o.Names)
	if err != nil {
		x.Close()
		return nil, err
	}
	x.CACert = certPEM
	ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(o.Address, 443))
	if err != nil {
		x.Close()
		return nil, err
	}
	x.closers = append(x.closers, ln)
	mux := http.NewServeMux()
	// websocket.Server, not websocket.Handler: clients that are not browsers
	// (the app) send no Origin header, and Handler refuses those.
	mux.Handle("/", websocket.Server{
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler:   func(ws *websocket.Conn) { io.Copy(ws, ws) },
	})
	srv := &http.Server{Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	go srv.Serve(tls.NewListener(ln, srv.TLSConfig))

	if o.OtherPort != 0 {
		ol, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(o.Address, uint16(o.OtherPort)))
		if err == nil {
			x.closers = append(x.closers, ol)
			go func() {
				for {
					c, err := ol.Accept()
					if err != nil {
						return
					}
					io.WriteString(c, "other service\n")
					c.Close()
				}
			}()
		}
	}
	return x, nil
}

func (x *Exit) Close() {
	for _, c := range x.closers {
		c.Close()
	}
	x.dev.Close()
}

func serveDNS(pc net.PacketConn, addr netip.Addr, names []string) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
		known := false
		for _, nm := range names {
			if nm == name {
				known = true
			}
		}
		rh := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true}
		if !known {
			rh.RCode = dnsmessage.RCodeNameError
		}
		b := dnsmessage.NewBuilder(nil, rh)
		b.EnableCompression()
		b.StartQuestions()
		b.Question(q)
		b.StartAnswers()
		if known && q.Type == dnsmessage.TypeA && addr.Is4() {
			b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.AResource{A: addr.As4()})
		}
		out, err := b.Finish()
		if err == nil {
			pc.WriteTo(out, from)
		}
	}
}

func selfSigned(names []string) ([]byte, tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: names[0]},
		DNSNames:              names[:1], // only the relay name is in the cert
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	pemBytes := pemEncode("CERTIFICATE", der)
	return pemBytes, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func pemEncode(t string, der []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(der)
	var sb strings.Builder
	sb.WriteString("-----BEGIN " + t + "-----\n")
	for len(b64) > 64 {
		sb.WriteString(b64[:64] + "\n")
		b64 = b64[64:]
	}
	sb.WriteString(b64 + "\n-----END " + t + "-----\n")
	return []byte(sb.String())
}
