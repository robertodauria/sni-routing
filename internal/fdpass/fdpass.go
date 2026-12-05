// Package fdpass hands accepted TCP connections from one process to another
// over a Unix socket.
//
// The Unix socket is a SOCK_SEQPACKET socket ("unixpacket" in Go): it is
// connection-oriented, so the receiver can ask the kernel who connected, and
// it preserves message boundaries, so each handoff is exactly one message
// carrying exactly one file descriptor.
package fdpass

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Network is the Go network name of the handoff socket.
const Network = "unixpacket"

// ErrPeerNotAllowed is returned when the process on the other end of the Unix
// socket does not run as an allowed user.
var ErrPeerNotAllowed = errors.New("peer uid not allowed")

// Space for the control message carrying a single fd (one 4-byte int).
var cmsgFdSize = unix.CmsgSpace(4)

// SendFD sends conn's file descriptor over unixConn using SCM_RIGHTS.
//
// The receiver gets a new descriptor for the same kernel socket. The caller
// still holds its own and should close it once SendFD returns: the connection
// stays open for as long as the receiver holds its descriptor.
func SendFD(unixConn *net.UnixConn, conn *net.TCPConn) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("get syscall conn: %w", err)
	}

	// Use the descriptor in place. conn.File() would duplicate it and, through
	// File.Fd, switch the shared socket to blocking mode.
	var sendErr error
	err = rawConn.Control(func(fd uintptr) {
		rights := unix.UnixRights(int(fd))
		// One byte of payload: ancillary data needs a message to ride on.
		_, _, sendErr = unixConn.WriteMsgUnix([]byte{0}, rights, nil)
	})
	if err != nil {
		return fmt.Errorf("raw control: %w", err)
	}
	if sendErr != nil {
		return fmt.Errorf("sendmsg: %w", sendErr)
	}
	return nil
}

// ReceiveFD receives one TCP connection from unixConn.
func ReceiveFD(unixConn *net.UnixConn) (*net.TCPConn, error) {
	buf := make([]byte, 1)
	oob := make([]byte, cmsgFdSize)

	// ReadMsgUnix waits for the message to arrive, and on Linux marks the
	// received descriptor close-on-exec.
	n, oobn, flags, _, err := unixConn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, fmt.Errorf("recvmsg: %w", err)
	}

	// Take ownership of every descriptor in the message before any other
	// check, so that none leaks on an error path.
	var fds []int
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("parse control message: %w", err)
	}
	for i := range msgs {
		got, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			continue
		}
		fds = append(fds, got...)
	}
	closeAll := func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	}

	if n == 0 {
		closeAll()
		return nil, errors.New("connection closed before handoff")
	}
	if flags&unix.MSG_CTRUNC != 0 {
		closeAll()
		return nil, errors.New("control message truncated")
	}
	if len(fds) != 1 {
		closeAll()
		return nil, fmt.Errorf("expected 1 file descriptor, got %d", len(fds))
	}

	file := os.NewFile(uintptr(fds[0]), "received-conn")
	conn, err := net.FileConn(file)
	file.Close() // FileConn dups the fd, so we can close the original
	if err != nil {
		return nil, fmt.Errorf("create conn from file: %w", err)
	}

	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("received fd is not a TCP connection: %T", conn)
	}
	return tcpConn, nil
}

// PeerUID returns the user ID of the process on the other end of unixConn.
//
// The kernel records the credentials (SO_PEERCRED) when the peer calls
// connect or listen, so they cannot be forged by the peer.
func PeerUID(unixConn *net.UnixConn) (uint32, error) {
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("get syscall conn: %w", err)
	}

	var ucred *unix.Ucred
	var credErr error
	err = rawConn.Control(func(fd uintptr) {
		ucred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil {
		return 0, fmt.Errorf("raw control: %w", err)
	}
	if credErr != nil {
		return 0, fmt.Errorf("getsockopt SO_PEERCRED: %w", credErr)
	}
	return ucred.Uid, nil
}

// CheckPeerUID returns ErrPeerNotAllowed unless the process on the other end
// of unixConn runs as one of the allowed user IDs.
func CheckPeerUID(unixConn *net.UnixConn, allowed ...uint32) error {
	uid, err := PeerUID(unixConn)
	if err != nil {
		return err
	}
	for _, a := range allowed {
		if uid == a {
			return nil
		}
	}
	return fmt.Errorf("%w: %d", ErrPeerNotAllowed, uid)
}

// Dial connects to the handoff socket at path.
func Dial(path string, timeout time.Duration) (*net.UnixConn, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.Dial(Network, path)
	if err != nil {
		return nil, err
	}
	return c.(*net.UnixConn), nil
}

// Listen creates the handoff socket at path.
func Listen(path string) (*net.UnixListener, error) {
	return net.ListenUnix(Network, &net.UnixAddr{Name: path, Net: Network})
}
