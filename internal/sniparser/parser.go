// Package sniparser extracts the SNI hostname from a TLS ClientHello message.
package sniparser

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
)

var (
	ErrNotTLS           = errors.New("not a TLS handshake")
	ErrNotClientHello   = errors.New("not a ClientHello message")
	ErrNoSNI            = errors.New("no SNI extension found")
	ErrInvalidExtension = errors.New("invalid SNI extension format")
)

const (
	recordTypeHandshake    = 22
	handshakeTypeClientHello = 1
	extensionTypeSNI       = 0
	sniTypeHostname        = 0
)

// PeekSNI reads the SNI hostname from a TCP connection without consuming
// the bytes from the connection's read buffer using MSG_PEEK.
func PeekSNI(conn *net.TCPConn) (string, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return "", err
	}

	buf := make([]byte, 1500)
	var n int
	var readErr error

	err = rawConn.Read(func(fd uintptr) bool {
		n, _, readErr = syscall.Recvfrom(int(fd), buf, syscall.MSG_PEEK)
		// Return false if we got EAGAIN/EWOULDBLOCK to tell Go to wait and retry
		if readErr == syscall.EAGAIN || readErr == syscall.EWOULDBLOCK {
			return false
		}
		return true
	})
	if err != nil {
		return "", err
	}
	if readErr != nil {
		return "", readErr
	}

	return ParseClientHelloSNI(buf[:n])
}

// ParseClientHelloSNI parses a TLS ClientHello message and extracts the SNI hostname.
func ParseClientHelloSNI(data []byte) (string, error) {
	// Need at least TLS record header (5 bytes) + handshake header (4 bytes)
	if len(data) < 9 {
		return "", ErrNotTLS
	}

	// TLS Record Layer
	// byte 0: content type (22 = handshake)
	// bytes 1-2: version
	// bytes 3-4: length
	if data[0] != recordTypeHandshake {
		return "", ErrNotTLS
	}

	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < 5+recordLen {
		// We might have a partial read, try to parse what we have
		recordLen = len(data) - 5
	}

	handshake := data[5:]
	if len(handshake) < 4 {
		return "", ErrNotClientHello
	}

	// Handshake header
	// byte 0: handshake type (1 = ClientHello)
	// bytes 1-3: length (24-bit)
	if handshake[0] != handshakeTypeClientHello {
		return "", ErrNotClientHello
	}

	// ClientHello structure:
	// bytes 0-1: client version
	// bytes 2-33: random (32 bytes)
	// byte 34: session ID length
	// followed by: session ID, cipher suites, compression methods, extensions

	if len(handshake) < 38 {
		return "", ErrNoSNI
	}

	pos := 4 // Skip handshake type and length

	// Skip client version (2 bytes) and random (32 bytes)
	pos += 34

	// Session ID
	if pos >= len(handshake) {
		return "", ErrNoSNI
	}
	sessionIDLen := int(handshake[pos])
	pos += 1 + sessionIDLen

	// Cipher suites
	if pos+2 > len(handshake) {
		return "", ErrNoSNI
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(handshake[pos:]))
	pos += 2 + cipherSuitesLen

	// Compression methods
	if pos >= len(handshake) {
		return "", ErrNoSNI
	}
	compressionLen := int(handshake[pos])
	pos += 1 + compressionLen

	// Extensions
	if pos+2 > len(handshake) {
		return "", ErrNoSNI
	}
	extensionsLen := int(binary.BigEndian.Uint16(handshake[pos:]))
	pos += 2

	endPos := pos + extensionsLen
	if endPos > len(handshake) {
		endPos = len(handshake)
	}

	// Parse extensions looking for SNI
	for pos+4 <= endPos {
		extType := binary.BigEndian.Uint16(handshake[pos:])
		extLen := int(binary.BigEndian.Uint16(handshake[pos+2:]))
		pos += 4

		if pos+extLen > endPos {
			break
		}

		if extType == extensionTypeSNI {
			return parseSNIExtension(handshake[pos : pos+extLen])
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
			return string(data[pos : pos+nameLen]), nil
		}

		pos += nameLen
	}

	return "", ErrNoSNI
}
