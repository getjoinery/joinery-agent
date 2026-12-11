package primitives

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The transfer proxy: how a quiet site's backup data still moves.
//
// A quiet site (a dormant copy, a frozen source) sends nothing: the machine's
// firewall refuses every connection its web user opens (_site_state.sh, and in
// a site container its host's site_quiet_host.sh). The words that move backup
// data on such a site run as that same web user (AsSiteUser), because they
// write into its backups folder. The firewall is NOT opened for them. The
// agent, which is root and which the firewall never stopped, carries their
// connections instead: for as long as one such word runs it listens on
// loopback (which the firewall passes for everyone) as an HTTPS proxy, and
// hands the word its address in https_proxy, which libcurl reads.
//
// What the proxy will do, and nothing else:
//   - CONNECT only, to port 443 only, with this run's own random credential;
//   - only to the hosts the word names (StorageHosts), when it names any:
//     copy_stage names the hosts of the links the management node signed;
//   - never to this machine (loopback or any address on its interfaces), a
//     private network or a link-local address, checked on the address
//     actually dialled, after the name is resolved;
//   - a bounded number of connections at once. A process of the web user can
//     fill them without the credential and starve the transfer; it can kill
//     the transfer outright already, so that buys it nothing.
//
// When the word returns the proxy closes its listener and every connection it
// carries. Nothing is left that the site can use afterwards: no group, no
// file, no firewall rule, no socket of its own that reaches anything. That is
// the whole reason for this shape. A firewall exception keyed on a group can
// be kept with a setgid file, and one keyed on a group or a control group
// follows a socket handed to another process; a connection that exists only
// inside the agent ends when the agent ends it.
//
// What it does not claim: while a word runs, the credential is in that word's
// environment, which any process of the same user can read. So for the length
// of a transfer, code running as the web user can reach what the word could:
// the named storage hosts for copy_stage, any public host on port 443 for the
// words that cannot name theirs (transfer_proxy_test.go lists which). A quiet
// site runs no cron and answers 503, so that is code the transfer itself
// started, or a request the owner made through the look.

// carryTransfer starts the proxy for a ReachesStorage word on a quiet site and
// returns its address and what stops it. For any other word, and on a live
// site, it returns no address and a stop that does nothing.
func carryTransfer(env *ExecEnv, p Primitive, params Params) (string, func(), error) {
	nothing := func() {}
	if p.Script == nil || !p.Script.ReachesStorage {
		return "", nothing, nil
	}
	st, err := ReadSiteState(env)
	if err != nil {
		return "", nothing, err
	}
	if st.Reason == "" {
		return "", nothing, nil
	}
	var hosts []string
	if p.Script.StorageHosts != nil {
		hosts = p.Script.StorageHosts(params)
	}
	proxy, err := startTransferProxy(hosts)
	if err != nil {
		return "", nothing, fmt.Errorf("this site is quiet and the agent could not start the proxy that carries its transfer: %w", err)
	}
	return proxy.URL(), proxy.Close, nil
}

// transferProxyMaxConns bounds the connections carried at once. A backup
// upload uses a handful.
const transferProxyMaxConns = 32

// transferProxyHeaderMax bounds the request head read from a client.
const transferProxyHeaderMax = 8192

type transferProxy struct {
	ln    net.Listener
	token string
	hosts map[string]bool // nil: any host

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
	slots  chan struct{}

	// ctx ends at Close, so a connection still being made does not hold the
	// word's return.
	ctx    context.Context
	cancel context.CancelFunc

	// dial is replaced in tests, which have no public address to reach.
	dial func(ctx context.Context, hostport string) (net.Conn, error)
}

// startTransferProxy listens on loopback. hosts, when not empty, are the only
// names it will connect to.
func startTransferProxy(hosts []string) (*transferProxy, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &transferProxy{
		ctx:    ctx,
		cancel: cancel,
		ln:     ln,
		token:  hex.EncodeToString(raw),
		conns:  map[net.Conn]struct{}{},
		slots:  make(chan struct{}, transferProxyMaxConns),
		dial:   dialPublic,
	}
	if len(hosts) > 0 {
		p.hosts = map[string]bool{}
		for _, h := range hosts {
			p.hosts[strings.ToLower(h)] = true
		}
	}
	p.wg.Add(1)
	go p.serve()
	return p, nil
}

// URL is what the word is given as https_proxy.
func (p *transferProxy) URL() string {
	return "http://transfer:" + p.token + "@" + p.ln.Addr().String()
}

// Close ends the listener and every connection the proxy carries, and waits
// for them. After it returns the proxy reaches nothing.
func (p *transferProxy) Close() {
	p.mu.Lock()
	p.closed = true
	p.cancel()
	_ = p.ln.Close()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *transferProxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = c.Close()
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *transferProxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
	_ = c.Close()
}

func (p *transferProxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		select {
		case p.slots <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		if !p.track(c) {
			<-p.slots
			continue
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer func() { <-p.slots }()
			defer p.untrack(c)
			p.handle(c)
		}()
	}
}

func proxyRefuse(c net.Conn, code int, why string) {
	body := why + "\n"
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}

func (p *transferProxy) handle(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(io.LimitReader(c, transferProxyHeaderMax))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("transfer:"+p.token))
	if subtle.ConstantTimeCompare([]byte(req.Header.Get("Proxy-Authorization")), []byte(want)) != 1 {
		proxyRefuse(c, http.StatusProxyAuthRequired, "joinery transfer proxy: this run's credential is required")
		return
	}
	if req.Method != http.MethodConnect {
		proxyRefuse(c, http.StatusMethodNotAllowed, "joinery transfer proxy: CONNECT only")
		return
	}
	host, port, err := net.SplitHostPort(req.Host)
	if err != nil || port != "443" {
		proxyRefuse(c, http.StatusForbidden, "joinery transfer proxy: port 443 only; a quiet site's transfers reach storage there and nowhere else")
		return
	}
	host = strings.ToLower(host)
	if host == "" {
		proxyRefuse(c, http.StatusForbidden, "joinery transfer proxy: no host was named")
		return
	}
	if p.hosts != nil && !p.hosts[host] {
		proxyRefuse(c, http.StatusForbidden, "joinery transfer proxy: "+host+" is not a storage host this step was given")
		return
	}
	ctx, cancel := context.WithTimeout(p.ctx, 30*time.Second)
	up, err := p.dial(ctx, net.JoinHostPort(host, "443"))
	cancel()
	if err != nil {
		proxyRefuse(c, http.StatusBadGateway, "joinery transfer proxy: could not reach "+host+": "+err.Error())
		return
	}
	if !p.track(up) {
		return
	}
	defer p.untrack(up)
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	// The limit was for the head. Whatever arrived behind it is sent on
	// first, then the tunnel reads the client directly.
	early, _ := br.Peek(br.Buffered())
	client := io.MultiReader(bytes.NewReader(append([]byte(nil), early...)), c)
	// When either side ends, the other is closed whole, not half: TLS as curl
	// uses it needs no half-open tunnel, and a half-open one is a connection
	// that can outlive its use.
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, client); _ = up.Close(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); _ = c.Close(); done <- struct{}{} }()
	<-done
	<-done
}

// errNotPublic is why a dial is refused.
var errNotPublic = errors.New("that is this machine or not a public address")

// ownAddresses is this machine's interface addresses, read when a proxy
// starts. A variable so a test can stand in for the machine.
var ownAddresses = func() []net.IP {
	var out []net.IP
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP)
		}
	}
	return out
}

// inwardV4 are IPv4 ranges that are not somewhere a storage service could be
// and that net.IP's own tests do not cover.
var inwardV4 = mustCIDRs("0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4")

func mustCIDRs(list ...string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range list {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// publicAddress reports whether ip is somewhere a storage service could be:
// not this machine, a private or shared network, a link-local address (a
// cloud's metadata service among them), multicast, unspecified or a reserved
// range. An IPv6 address that carries an IPv4 one (NAT64, 6to4) is judged by
// the IPv4 address inside it as well.
func publicAddress(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		for _, n := range inwardV4 {
			if n.Contains(v4) {
				return false
			}
		}
		return true
	}
	v6 := ip.To16()
	if v6 == nil {
		return false
	}
	// NAT64 64:ff9b::/96: the IPv4 address is the last four bytes.
	if v6[0] == 0x00 && v6[1] == 0x64 && v6[2] == 0xff && v6[3] == 0x9b {
		return publicAddress(net.IPv4(v6[12], v6[13], v6[14], v6[15]))
	}
	// 6to4 2002::/16: the IPv4 address is bytes 2 to 5.
	if v6[0] == 0x20 && v6[1] == 0x02 {
		return publicAddress(net.IPv4(v6[2], v6[3], v6[4], v6[5]))
	}
	// Documentation 2001:db8::/32.
	if v6[0] == 0x20 && v6[1] == 0x01 && v6[2] == 0x0d && v6[3] == 0xb8 {
		return false
	}
	return true
}

// dialPublic connects to hostport, refusing at the socket any address that is
// not public: the check is on the address being dialled, after resolution, so
// a name that resolves inward is refused too.
func dialPublic(ctx context.Context, hostport string) (net.Conn, error) {
	d := net.Dialer{
		Timeout: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if !publicAddress(ip) {
				return errNotPublic
			}
			for _, own := range ownAddresses() {
				if own.Equal(ip) {
					return errNotPublic
				}
			}
			return nil
		},
	}
	return d.DialContext(ctx, "tcp", hostport)
}
