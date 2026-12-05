// Package sniparser extracts the SNI hostname from a TLS ClientHello message.
package sniparser

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"
)

var (
	ErrNotTLS           = errors.New("not a TLS handshake")
	ErrNotClientHello   = errors.New("not a ClientHello message")
	ErrNoSNI            = errors.New("no SNI extension found")
	ErrInvalidExtension = errors.New("invalid SNI extension format")
	ErrMalformed        = errors.New("malformed ClientHello")
	ErrTooLarge         = errors.New("ClientHello too large")
)

const (
	recordTypeHandshake      = 22
	handshakeTypeClientHello = 1
	extensionTypeSNI         = 0
	sniTypeHostname          = 0

	recordHeaderLen    = 5
	handshakeHeaderLen = 4

	// maxRecordLen is the largest TLS record payload we accept (2^14 plus the
	// expansion allowance of RFC 8446 section 5.2).
	maxRecordLen = 16384 + 256

	// MaxClientHelloLen caps the bytes we are willing to wait for. The
	// ClientHello stays in the kernel receive queue while we peek, so the cap
	// must stay well below the initial receive buffer. Real ClientHellos are
	// under 4 KiB, including post-quantum key shares.
	MaxClientHelloLen = 16384

	initialPeekLen = 4096
)

// incompleteError reports that more bytes are needed before the ClientHello
// can be parsed. need is the smallest stream length that could be enough.
type incompleteError struct {
	need int
}

func (e *incompleteError) Error() string {
	return fmt.Sprintf("incomplete ClientHello: need at least %d bytes", e.need)
}

// PeekSNI waits until the whole ClientHello is available on conn and returns
// its SNI hostname, lowercased. It uses MSG_PEEK, so no bytes are consumed and
// the connection can be handed to another process untouched.
//
// PeekSNI gives up after timeout. A ClientHello without a server name returns
// ErrNoSNI.
func PeekSNI(conn *net.TCPConn, timeout time.Duration) (string, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return "", err
	}

	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	// Deadlines live in this process, not in the socket, but clear ours
	// anyway so the conn is left as we found it.
	defer conn.SetReadDeadline(time.Time{})

	buf := make([]byte, initialPeekLen)
	var hello []byte
	var peekErr error

	err = rawConn.Read(func(fd uintptr) bool {
		for {
			n, _, rerr := syscall.Recvfrom(int(fd), buf, syscall.MSG_PEEK)
			if rerr == syscall.EINTR {
				continue
			}
			if rerr == syscall.EAGAIN || rerr == syscall.EWOULDBLOCK {
				return false
			}
			if rerr != nil {
				peekErr = rerr
				return true
			}
			if n == 0 {
				peekErr = io.ErrUnexpectedEOF
				return true
			}

			var inc *incompleteError
			hello, peekErr = reassemble(buf[:n])
			if !errors.As(peekErr, &inc) {
				return true
			}
			peekErr = nil
			if inc.need > MaxClientHelloLen+recordHeaderLen {
				peekErr = ErrTooLarge
				return true
			}
			if inc.need > len(buf) {
				// MSG_PEEK always returns the queue from its start, so
				// peek again with a buffer that fits what we need.
				buf = make([]byte, inc.need)
				continue
			}
			// The rest has not arrived yet. Returning false parks the
			// goroutine until the socket is readable again or the
			// deadline expires.
			return false
		}
	})
	if err != nil {
		return "", err
	}
	if peekErr != nil {
		return "", peekErr
	}

	return parseClientHello(hello)
}

// ParseClientHelloSNI extracts the SNI hostname from data, which must hold the
// complete ClientHello as sent on the wire (one or more TLS records).
func ParseClientHelloSNI(data []byte) (string, error) {
	hello, err := reassemble(data)
	if err != nil {
		return "", err
	}
	return parseClientHello(hello)
}

// reassemble walks the TLS records in data and returns the ClientHello
// handshake message they carry, without its handshake header. A ClientHello
// may be split across several records. If data ends before the message does,
// reassemble returns an *incompleteError.
func reassemble(data []byte) ([]byte, error) {
	var msg []byte
	off := 0
	for {
		if len(data) < off+recordHeaderLen {
			return nil, &incompleteError{need: off + recordHeaderLen}
		}
		// Record header: type (1), version (2), length (2).
		if data[off] != recordTypeHandshake || data[off+1] != 3 {
			return nil, ErrNotTLS
		}
		recLen := int(binary.BigEndian.Uint16(data[off+3:]))
		if recLen == 0 || recLen > maxRecordLen {
			return nil, ErrMalformed
		}
		end := off + recordHeaderLen + recLen
		if len(data) < end {
			// Check the message type as soon as its first byte is here, so
			// that we do not wait for the rest of something we will reject.
			if len(msg) == 0 && len(data) > off+recordHeaderLen &&
				data[off+recordHeaderLen] != handshakeTypeClientHello {
				return nil, ErrNotClientHello
			}
			return nil, &incompleteError{need: end}
		}
		msg = append(msg, data[off+recordHeaderLen:end]...)
		off = end

		if msg[0] != handshakeTypeClientHello {
			return nil, ErrNotClientHello
		}
		if len(msg) < handshakeHeaderLen {
			continue
		}
		// Handshake header: type (1), length (3).
		bodyLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
		if bodyLen > MaxClientHelloLen {
			return nil, ErrTooLarge
		}
		if len(msg) >= handshakeHeaderLen+bodyLen {
			return msg[handshakeHeaderLen : handshakeHeaderLen+bodyLen], nil
		}
	}
}

// parseClientHello extracts the SNI hostname from a complete ClientHello body.
func parseClientHello(hello []byte) (string, error) {
	// ClientHello body:
	// bytes 0-1: client version
	// bytes 2-33: random (32 bytes)
	// followed by: session ID, cipher suites, compression methods, extensions
	pos := 34

	// Session ID
	if pos+1 > len(hello) {
		return "", ErrMalformed
	}
	pos += 1 + int(hello[pos])

	// Cipher suites
	if pos+2 > len(hello) {
		return "", ErrMalformed
	}
	pos += 2 + int(binary.BigEndian.Uint16(hello[pos:]))

	// Compression methods
	if pos+1 > len(hello) {
		return "", ErrMalformed
	}
	pos += 1 + int(hello[pos])

	// Extensions are optional in TLS 1.2 and earlier.
	if pos == len(hello) {
		return "", ErrNoSNI
	}
	if pos+2 > len(hello) {
		return "", ErrMalformed
	}
	extensionsLen := int(binary.BigEndian.Uint16(hello[pos:]))
	pos += 2

	endPos := pos + extensionsLen
	if endPos > len(hello) {
		return "", ErrMalformed
	}

	// Parse extensions looking for SNI
	for pos+4 <= endPos {
		extType := binary.BigEndian.Uint16(hello[pos:])
		extLen := int(binary.BigEndian.Uint16(hello[pos+2:]))
		pos += 4

		if pos+extLen > endPos {
			return "", ErrMalformed
		}

		if extType == extensionTypeSNI {
			return parseSNIExtension(hello[pos : pos+extLen])
		}

		pos += extLen
	}

	return "", ErrNoSNI
}

func parseSNIExtension(data []byte) (string, error) {
	// SNI extension structure:
	// bytes 0-1: SNI list length
	// for each entry:
	//   byte 0: name type (0 = hostname)
	//   bytes 1-2: name length
	//   bytes 3+: name

	if len(data) < 5 {
		return "", ErrInvalidExtension
	}

	listLen := int(binary.BigEndian.Uint16(data))
	if listLen+2 > len(data) {
		return "", ErrInvalidExtension
	}

	pos := 2
	for pos+3 <= 2+listLen {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1:]))
		pos += 3

		if pos+nameLen > len(data) {
			return "", ErrInvalidExtension
		}

		if nameType == sniTypeHostname {
			// Hostnames are case-insensitive (RFC 6066 section 3).
			return strings.ToLower(string(data[pos : pos+nameLen])), nil
		}

		pos += nameLen
	}

	return "", ErrNoSNI
}
