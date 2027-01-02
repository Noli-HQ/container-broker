package containerbridge

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestParseClientHelloSNI(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{
			ServerName:         "Api.Anthropic.COM",
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
		_ = tc.Close()
	}()

	raw, sni, err := ReadClientHelloRecord(c2)
	if err != nil {
		t.Fatalf("ReadClientHelloRecord failed: %v", err)
	}
	if sni != "api.anthropic.com" {
		t.Fatalf("expected lowercase SNI api.anthropic.com, got %q", sni)
	}
	if len(raw) < 47 || raw[0] != 0x16 {
		t.Fatalf("unexpected raw ClientHello record length %d", len(raw))
	}

	// Non-TLS data must fail with ErrInvalidClientHello.
	if _, _, err := ReadClientHelloRecord(bytes.NewReader([]byte("GET / HTTP/1.1\r\n\r\n"))); !errors.Is(err, ErrInvalidClientHello) {
		t.Fatalf("expected ErrInvalidClientHello, got %v", err)
	}

	// ClientHello without SNI (IP literal ServerName omits SNI extension).
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	go func() {
		tc := tls.Client(p1, &tls.Config{
			ServerName:         "1.1.1.1",
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
		_ = tc.Close()
	}()
	if _, _, err := ReadClientHelloRecord(p2); !errors.Is(err, ErrMissingSNI) {
		t.Fatalf("expected ErrMissingSNI for IP ServerName, got %v", err)
	}
}

func TestParseClientHelloSNIRejectsMultipleNames(t *testing.T) {
	// Craft a minimal ClientHello record with two host_name entries inside server_name (RFC 6066 violation).
	var sniList bytes.Buffer
	sniList.WriteByte(0)
	_ = binary.Write(&sniList, binary.BigEndian, uint16(len("a.example")))
	sniList.WriteString("a.example")
	sniList.WriteByte(0)
	_ = binary.Write(&sniList, binary.BigEndian, uint16(len("b.example")))
	sniList.WriteString("b.example")

	var ext bytes.Buffer
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&ext, binary.BigEndian, uint16(2+sniList.Len()))
	_ = binary.Write(&ext, binary.BigEndian, uint16(sniList.Len()))
	ext.Write(sniList.Bytes())

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})             // legacy_version
	body.Write(make([]byte, 32))               // random
	body.WriteByte(0)                          // session_id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher_suites
	body.Write([]byte{0x01, 0x00})             // compression
	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(4+body.Len()))
	rec.WriteByte(0x01)
	l := body.Len()
	rec.Write([]byte{byte(l >> 16), byte(l >> 8), byte(l)})
	rec.Write(body.Bytes())

	if _, err := ParseClientHelloSNI(rec.Bytes()); !errors.Is(err, ErrInvalidClientHello) {
		t.Fatalf("expected ErrInvalidClientHello for duplicate host_name entries, got %v", err)
	}
}

func TestIsBlockedIP(t *testing.T) {
	hostIPs := []netip.Addr{netip.MustParseAddr("203.0.113.42")}
	blocked := []string{
		"0.0.0.0",
		"0.1.2.3",
		"127.0.0.1",
		"127.255.255.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.5",
		"100.64.0.1",
		"100.100.100.100",
		"169.254.169.254",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.5",
		"64:ff9b::127.0.0.1",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::10.0.0.1",
		"fc00::1",
		"fe80::1",
		"ff02::1",
		"203.0.113.42", // local host interface IP
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !IsBlockedIP(addr, hostIPs) {
			t.Errorf("expected %s to be blocked", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"160.79.104.10",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if IsBlockedIP(addr, hostIPs) {
			t.Errorf("expected public IP %s to be allowed", s)
		}
	}
}

func TestNewPinnedDialerBlocksLoopback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	d := NewPinnedDialer(2*time.Second, func() []netip.Addr { return nil })
	conn, err := d.Dial("tcp", ln.Addr().String())
	if err == nil {
		_ = conn.Close()
		t.Fatalf("expected pinned dialer to block loopback %s", ln.Addr())
	}
	if !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP, got %v", err)
	}
}

func TestDockerDemuxConn(t *testing.T) {
	var wire bytes.Buffer
	writeFrame := func(stream byte, data string) {
		var hdr [8]byte
		hdr[0] = stream
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(data)))
		wire.Write(hdr[:])
		wire.WriteString(data)
	}
	writeFrame(1, "hello ")
	writeFrame(2, "warn1;")
	writeFrame(1, "world")
	writeFrame(2, "warn2")

	var stderr bytes.Buffer
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		_, _ = c1.Write(wire.Bytes())
		_ = c1.Close()
	}()

	demux := NewDockerDemuxConn(c2, bufio.NewReader(c2), func(b []byte) {
		stderr.Write(b)
	})
	stdout, err := io.ReadAll(demux)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if string(stdout) != "hello world" {
		t.Fatalf("stdout mismatch: %q", string(stdout))
	}
	if stderr.String() != "warn1;warn2" {
		t.Fatalf("stderr mismatch: %q", stderr.String())
	}
}

func TestEphemeralCA(t *testing.T) {
	ca, err := NewEphemeralCA("thread-test-1")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.LeafFor("api.anthropic.com")
	if err != nil {
		t.Fatal(err)
	}
	leaf2, err := ca.LeafFor("API.ANTHROPIC.COM")
	if err != nil {
		t.Fatal(err)
	}
	if leaf != leaf2 {
		t.Fatalf("expected cached leaf cert on second lookup")
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("failed to parse CA PEM")
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{
		DNSName: "api.anthropic.com",
		Roots:   pool,
	}); err != nil {
		t.Fatalf("leaf failed verification for api.anthropic.com: %v", err)
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{
		DNSName: "evil.example",
		Roots:   pool,
	}); err == nil {
		t.Fatalf("leaf unexpectedly verified for evil.example")
	}
}

func TestExecFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteExecFrame(&buf, ExecFrameStdin, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := WriteExecFrame(&buf, ExecFrameEOF, nil); err != nil {
		t.Fatal(err)
	}
	if err := WriteExecResizeFrame(&buf, 120, 42); err != nil {
		t.Fatal(err)
	}
	kind, payload, err := ReadExecFrame(&buf)
	if err != nil || kind != ExecFrameStdin || string(payload) != "ping" {
		t.Fatalf("frame 1 mismatch: kind=%d payload=%q err=%v", kind, payload, err)
	}
	kind, payload, err = ReadExecFrame(&buf)
	if err != nil || kind != ExecFrameEOF || len(payload) != 0 {
		t.Fatalf("frame 2 mismatch: kind=%d payload=%q err=%v", kind, payload, err)
	}
	kind, payload, err = ReadExecFrame(&buf)
	if err != nil || kind != ExecFrameResize {
		t.Fatalf("frame 3 mismatch: kind=%d payload=%x err=%v", kind, payload, err)
	}
	cols, rows, err := ParseExecResizePayload(payload)
	if err != nil || cols != 120 || rows != 42 {
		t.Fatalf("resize decode mismatch: cols=%d rows=%d err=%v", cols, rows, err)
	}
	if err := WriteExecResizeFrame(&buf, 0, 24); err == nil {
		t.Fatal("expected cols=0 resize frame rejected")
	}
	if err := WriteExecResizeFrame(&buf, 1001, 24); err == nil {
		t.Fatal("expected cols=1001 resize frame rejected")
	}
	if err := WriteExecResizeFrame(&buf, 80, 501); err == nil {
		t.Fatal("expected rows=501 resize frame rejected")
	}
	if _, _, err := ParseExecResizePayload([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected short resize payload rejected")
	}
}

func TestProtocolVersionSplitConstants(t *testing.T) {
	if ProtocolVersion != BridgeProtocolVersion {
		t.Fatalf("ProtocolVersion (%d) must mirror BridgeProtocolVersion (%d)", ProtocolVersion, BridgeProtocolVersion)
	}
	if BridgeProtocolVersion != 2 {
		t.Fatalf("expected BridgeProtocolVersion == 2, got %d", BridgeProtocolVersion)
	}
	if IngressProtocolVersion != 1 {
		t.Fatalf("expected IngressProtocolVersion == 1, got %d", IngressProtocolVersion)
	}
	if ControlAPIVersion != 2 {
		t.Fatalf("expected ControlAPIVersion == 2, got %d", ControlAPIVersion)
	}
}

func TestPrivateAllowedPinnedDialerRules(t *testing.T) {
	hostIPs := []netip.Addr{netip.MustParseAddr("10.0.0.99"), netip.MustParseAddr("203.0.113.42")}
	allowed := []string{
		"1.1.1.1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.5",
		"100.64.0.1",
		"100.100.100.100",
		"fc00::1",
		"fd12:3456::1",
		"::ffff:10.0.0.5",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if IsBlockedPrivateAllowedIP(addr, hostIPs) {
			t.Errorf("expected %s to be allowed when allow_private_upstream=true", s)
		}
	}

	stillBlocked := []string{
		"0.0.0.0",
		"0.1.2.3",
		"100.100.100.200", // Alibaba Cloud metadata
		"127.0.0.1",
		"127.255.255.1",
		"169.254.169.254",
		"192.0.0.1",
		"198.18.0.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"64:ff9b::127.0.0.1",
		"64:ff9b::10.0.0.1",
		"64:ff9b:1::10.0.0.1",
		"100::1",
		"fd00:ec2::254", // AWS IPv6 IMDS
		"fe80::1",
		"ff02::1",
		"10.0.0.99",    // local host interface IP must still be blocked
		"203.0.113.42", // local host interface IP
	}
	for _, s := range stillBlocked {
		addr := netip.MustParseAddr(s)
		if !IsBlockedPrivateAllowedIP(addr, hostIPs) {
			t.Errorf("expected %s to remain blocked even with allow_private_upstream=true", s)
		}
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := NewPrivateAllowedPinnedDialer(2*time.Second, func() []netip.Addr { return nil })
	conn, err := d.Dial("tcp", ln.Addr().String())
	if err == nil {
		_ = conn.Close()
		t.Fatalf("expected private-allowed dialer to still block loopback %s", ln.Addr())
	}
	if !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP, got %v", err)
	}
}
