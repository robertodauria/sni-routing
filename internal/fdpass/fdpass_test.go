package fdpass

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHandoff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.sock")
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	client, err := net.Dial("tcp", tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := tcpLn.Accept()
	if err != nil {
		t.Fatal(err)
	}

	type result struct {
		conn *net.TCPConn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		uc, err := ln.AcceptUnix()
		if err != nil {
			done <- result{nil, err}
			return
		}
		defer uc.Close()
		if err := CheckPeerUID(uc, uint32(os.Getuid())); err != nil {
			done <- result{nil, err}
			return
		}
		// The receiver is deliberately ahead of the sender here.
		c, err := ReceiveFD(uc)
		done <- result{c, err}
	}()

	uc, err := Dial(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := SendFD(uc, accepted.(*net.TCPConn)); err != nil {
		t.Fatal(err)
	}
	uc.Close()
	accepted.Close() // the sender lets go; the receiver keeps the socket open

	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.conn.Close()

	if got, want := r.conn.RemoteAddr().String(), client.LocalAddr().String(); got != want {
		t.Errorf("remote addr = %s, want %s", got, want)
	}

	client.Write([]byte("ping"))
	buf := make([]byte, 4)
	r.conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(r.conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("read = %q, %v", buf, err)
	}
	r.conn.Write([]byte("pong"))
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("read = %q, %v", buf, err)
	}
}

func TestCheckPeerUID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.sock")
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	uc, err := Dial(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	peer, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	if err := CheckPeerUID(peer, uint32(os.Getuid())); err != nil {
		t.Errorf("own uid refused: %v", err)
	}
	if err := CheckPeerUID(peer, uint32(os.Getuid())+1); !errors.Is(err, ErrPeerNotAllowed) {
		t.Errorf("err = %v, want ErrPeerNotAllowed", err)
	}
}

func TestReceiveFDClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.sock")
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	uc, err := Dial(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	uc.Close()

	if _, err := ReceiveFD(peer); err == nil {
		t.Fatal("err = nil, want an error")
	}
}
