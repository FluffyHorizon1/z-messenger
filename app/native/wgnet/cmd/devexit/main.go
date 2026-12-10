// devexit: run the userspace test exit from a wg-quick server config
// (as written by app/tool/wg_dev_peer.dart), for local end-to-end tests.
//
//	go run ./cmd/devexit -conf /tmp/zwg/server/wg_confs/wg0.conf \
//	    -names relay.test,other.test -ca /tmp/zwg/relay-ca.pem
//
// Inside the tunnel, at the exit's address: DNS on 53 (the listed names),
// a TLS WebSocket echo on 443 (certificate for the first name only) and a
// plain TCP service on 8443. Runs until interrupted.
package main

import (
	"bufio"
	"flag"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"

	"zmessenger/wgnet/internal/devexit"
)

func main() {
	conf := flag.String("conf", "", "wg-quick server config")
	names := flag.String("names", "relay.test,other.test", "DNS names to answer")
	ca := flag.String("ca", "relay-ca.pem", "where to write the relay certificate")
	flag.Parse()
	f, err := os.Open(*conf)
	if err != nil {
		log.Fatal(err)
	}
	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	f.Close()
	port, _ := strconv.Atoi(kv["ListenPort"])
	addr := netip.MustParsePrefix(kv["Address"]).Addr()
	x, err := devexit.Start(devexit.Options{
		PrivateKey: kv["PrivateKey"], PeerPublicKey: kv["PublicKey"],
		ListenPort: port, Address: addr, PeerAllowed: kv["AllowedIPs"],
		Names: strings.Split(*names, ","), OtherPort: 8443,
	})
	if err != nil {
		log.Fatal("devexit: ", err)
	}
	defer x.Close()
	if err := os.WriteFile(*ca, x.CACert, 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("devexit up: udp :%d, tunnel address %s", port, addr)
	s := make(chan os.Signal, 1)
	signal.Notify(s, os.Interrupt)
	<-s
}
