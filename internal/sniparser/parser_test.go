package sniparser

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

// buildHello returns a ClientHello handshake message (with its handshake
// header) whose SNI extension comes after padLen bytes of padding extension.
// An empty sni omits the SNI extension.
func buildHello(sni string, padLen int) []byte {
	var ext []byte
	appendExt := func(typ uint16, body []byte) {
		ext = binary.BigEndian.AppendUint16(ext, typ)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(body)))
		ext = append(ext, body...)
	}
	if padLen > 0 {
		appendExt(21, make([]byte, padLen)) // padding
	}
	if sni != "" {
		var list []byte
		list = append(list, sniTypeHostname)
		list = binary.BigEndian.AppendUint16(list, uint16(len(sni)))
		list = append(list, sni...)
		body := binary.BigEndian.AppendUint16(nil, uint16(len(list)))
		appendExt(extensionTypeSNI, append(body, list...))
	}

	body := []byte{3, 3}                     // client version
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session ID length
	body = append(body, 0, 2, 0x13, 0x01)    // cipher suites
	body = append(body, 1, 0)                // compression methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	msg := []byte{handshakeTypeClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(msg, body...)
}

// records wraps msg in TLS handshake records of at most recLen payload bytes.
func records(msg []byte, recLen int) []byte {
	var out []byte
	for len(msg) > 0 {
		n := min(recLen, len(msg))
		out = append(out, recordTypeHandshake, 3, 1)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		out = append(out, msg[:n]...)
		msg = msg[n:]
	}
	return out
}

func TestParseClientHelloSNI(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		want    string
		wantErr error
	}{
		{name: "small", data: records(buildHello("test.local", 0), 16384), want: "test.local"},
		{name: "sni past 1500 bytes", data: records(buildHello("test.local", 3000), 16384), want: "test.local"},
		{name: "split across records", data: records(buildHello("test.local", 3000), 700), want: "test.local"},
		{name: "handshake header split across records", data: records(buildHello("test.local", 0), 2), want: "test.local"},
		{name: "lowercased", data: records(buildHello("Test.LOCAL", 0), 16384), want: "test.local"},
		{name: "no sni", data: records(buildHello("", 100), 16384), wantErr: ErrNoSNI},
		{name: "not tls", data: []byte("GET / HTTP/1.1\r\nHost: test.local\r\n\r\n"), wantErr: ErrNotTLS},
		{name: "not a client hello", data: records([]byte{2, 0, 0, 1, 0}, 16384), wantErr: ErrNotClientHello},
		{name: "too large", data: records(buildHello("test.local", MaxClientHelloLen), 16384), wantErr: ErrTooLarge},
		{name: "extensions overrun", data: func() []byte {
			h := buildHello("test.local", 0)
			h[3]-- // shorten the handshake length: the body now ends early
			return records(h[:len(h)-1], 16384)
		}(), wantErr: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseClientHelloSNI(tt.data)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("sni = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseClientHelloSNIIncomplete(t *testing.T) {
	data := records(buildHello("test.local", 3000), 700)
	// Every proper prefix must be reported as incomplete, never misparsed.
	for n := 0; n < len(data); n++ {
		_, err := ParseClientHelloSNI(data[:n])
		var inc *incompleteError
		if !errors.As(err, &inc) {
			t.Fatalf("prefix %d: err = %v, want incomplete", n, err)
		}
		if inc.need <= n || inc.need > len(data) {
			t.Fatalf("prefix %d: need = %d, want in (%d, %d]", n, inc.need, n, len(data))
		}
	}
}

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

func TestPeekSNI(t *testing.T) {
	data := records(buildHello("test.local", 6000), 1000)
	client, server := tcpPair(t)

	// Dribble the ClientHello in small pieces, as slow segments would.
	go func() {
		for off := 0; off < len(data); off += 900 {
			client.Write(data[off:min(off+900, len(data))])
			time.Sleep(5 * time.Millisecond)
		}
	}()

	sni, err := PeekSNI(server, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if sni != "test.local" {
		t.Errorf("sni = %q, want test.local", sni)
	}

	// Peeking must not consume anything: the bytes are all still there.
	got := make([]byte, len(data))
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	for n := 0; n < len(got); {
		m, err := server.Read(got[n:])
		if err != nil {
			t.Fatalf("read after peek: %v", err)
		}
		n += m
	}
	if string(got) != string(data) {
		t.Error("bytes read after peek differ from bytes sent")
	}
}

func TestPeekSNITimeout(t *testing.T) {
	data := records(buildHello("test.local", 3000), 16384)
	client, server := tcpPair(t)
	client.Write(data[:len(data)/2]) // and then nothing

	start := time.Now()
	_, err := PeekSNI(server, 200*time.Millisecond)
	var nerr net.Error
	if !errors.As(err, &nerr) || !nerr.Timeout() {
		t.Fatalf("err = %v, want timeout", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v, want about 200ms", d)
	}
}

func TestPeekSNIClosed(t *testing.T) {
	client, server := tcpPair(t)
	client.Close()
	if _, err := PeekSNI(server, 5*time.Second); err == nil {
		t.Fatal("err = nil, want an error")
	}
}
