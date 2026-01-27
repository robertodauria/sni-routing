// Package fdpass provides utilities for passing file descriptors over Unix sockets.
package fdpass

import (
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Size of control message buffer for passing a single fd.
// CmsgSpace returns the number of bytes needed for a control message
// with the specified data length (4 bytes for a single int fd).
var cmsgFdSize = unix.CmsgSpace(4)

// SendFD sends a file descriptor over a Unix socket connection.
// The fd is sent using SCM_RIGHTS ancillary data.
func SendFD(unixConn *net.UnixConn, conn net.Conn) error {
	// Get the underlying file descriptor
	var fd int
	switch c := conn.(type) {
	case *net.TCPConn:
		f, err := c.File()
		if err != nil {
			return fmt.Errorf("get file from TCPConn: %w", err)
		}
		fd = int(f.Fd())
		defer f.Close()
	default:
		return fmt.Errorf("unsupported connection type: %T", conn)
	}

	// Get the Unix socket's raw connection for sendmsg
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return fmt.Errorf("get syscall conn: %w", err)
	}

	// Build the ancillary data with SCM_RIGHTS
	rights := syscall.UnixRights(fd)

	// Send a single byte as the message (required for ancillary data)
	var sendErr error
	err = rawConn.Write(func(sockFd uintptr) bool {
		sendErr = syscall.Sendmsg(int(sockFd), []byte{0}, rights, nil, 0)
		return true
	})
	if err != nil {
		return fmt.Errorf("raw write: %w", err)
	}
	if sendErr != nil {
		return fmt.Errorf("sendmsg: %w", sendErr)
	}

	return nil
}

// ReceiveFD receives a file descriptor from a Unix socket connection.
// Returns a net.Conn wrapping the received fd.
func ReceiveFD(unixConn *net.UnixConn) (net.Conn, error) {
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("get syscall conn: %w", err)
	}

	// Buffer for the single byte message
	buf := make([]byte, 1)
	// Buffer for ancillary data (SCM_RIGHTS)
	oob := make([]byte, cmsgFdSize)

	var n, oobn int
	var recvErr error

	err = rawConn.Read(func(sockFd uintptr) bool {
		n, oobn, _, _, recvErr = syscall.Recvmsg(int(sockFd), buf, oob, 0)
		return true
	})
	if err != nil {
		return nil, fmt.Errorf("raw read: %w", err)
	}
	if recvErr != nil {
		return nil, fmt.Errorf("recvmsg: %w", recvErr)
	}
	if n == 0 {
		return nil, fmt.Errorf("connection closed")
	}

	// Parse the ancillary data to extract the fd
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("parse control message: %w", err)
	}
	if len(msgs) == 0 {
		return nil, fmt.Errorf("no control message received")
	}

	fds, err := syscall.ParseUnixRights(&msgs[0])
	if err != nil {
		return nil, fmt.Errorf("parse unix rights: %w", err)
	}
	if len(fds) == 0 {
		return nil, fmt.Errorf("no file descriptor received")
	}

	// Convert fd to net.Conn
	fd := fds[0]
	file := os.NewFile(uintptr(fd), "received-conn")
	if file == nil {
		return nil, fmt.Errorf("failed to create file from fd")
	}

	conn, err := net.FileConn(file)
	file.Close() // FileConn dups the fd, so we can close the original
	if err != nil {
		return nil, fmt.Errorf("create conn from file: %w", err)
	}

	return conn, nil
}
