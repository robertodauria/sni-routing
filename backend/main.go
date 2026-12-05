// Backend is an example service that receives file descriptors from the router.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"syscall"
	"time"
	"unsafe"

	"github.com/roberto/sni-routing/internal/fdpass"
)

var (
	socketPath = flag.String("socket", "/run/sni/backend.sock", "Unix socket path to listen on")
	certFile   = flag.String("cert", "/certs/server.crt", "TLS certificate file")
	keyFile    = flag.String("key", "/certs/server.key", "TLS private key file")
	name       = flag.String("name", "backend", "Service name for responses")
	routerUID  = flag.Int("router-uid", os.Getuid(), "User ID the router runs as; handoffs from any other user are refused")
	socketMode = flag.Uint("socket-mode", 0660, "Permission bits of the Unix socket")
)

// handoffTimeout bounds how long a connected router may take to send the fd.
const handoffTimeout = 5 * time.Second

// TCPInfo mirrors the Linux tcp_info struct for the fields we care about.
type TCPInfo struct {
	State       uint8
	CaState     uint8
	Retransmits uint8
	Probes      uint8
	Backoff     uint8
	Options     uint8
	WScale      uint8 // snd_wscale:4, rcv_wscale:4
	Delivery    uint8

	RTO    uint32
	ATO    uint32
	SndMss uint32
	RcvMss uint32

	Unacked uint32
	Sacked  uint32
	Lost    uint32
	Retrans uint32
	Fackets uint32

	// Times
	LastDataSent uint32
	LastAckSent  uint32
	LastDataRecv uint32
	LastAckRecv  uint32

	// Metrics
	PMTU        uint32
	RcvSsthresh uint32
	RTT         uint32 // smoothed RTT in usec
	RTTVar      uint32 // RTT variance in usec
	SndSsthresh uint32
	SndCwnd     uint32
	Advmss      uint32
	Reordering  uint32

	RcvRTT   uint32
	RcvSpace uint32

	TotalRetrans uint32
}

func getTCPInfo(conn net.Conn) (*TCPInfo, error) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, fmt.Errorf("not a TCP connection: %T", conn)
	}

	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("get syscall conn: %w", err)
	}

	var info TCPInfo
	var getsockoptErr error

	err = rawConn.Control(func(fd uintptr) {
		size := uint32(unsafe.Sizeof(info))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			syscall.IPPROTO_TCP,
			syscall.TCP_INFO,
			uintptr(unsafe.Pointer(&info)),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if errno != 0 {
			getsockoptErr = errno
		}
	})
	if err != nil {
		return nil, err
	}
	if getsockoptErr != nil {
		return nil, getsockoptErr
	}

	return &info, nil
}

func handleConnection(unixConn *net.UnixConn, tlsConfig *tls.Config, serviceName string) {
	// Receive the TCP connection fd from the router
	conn, err := receive(unixConn)
	if err != nil {
		log.Printf("Failed to receive fd: %v", err)
		return
	}
	defer conn.Close()

	serve(conn, tlsConfig, serviceName)
}

// receive takes one TCP connection from the router, after checking that the
// process on the other end of the Unix socket really is the router.
func receive(unixConn *net.UnixConn) (*net.TCPConn, error) {
	defer unixConn.Close()

	if err := fdpass.CheckPeerUID(unixConn, uint32(*routerUID)); err != nil {
		return nil, err
	}
	unixConn.SetDeadline(time.Now().Add(handoffTimeout))
	return fdpass.ReceiveFD(unixConn)
}

func serve(conn *net.TCPConn, tlsConfig *tls.Config, serviceName string) {
	remoteAddr := conn.RemoteAddr().String()
	log.Printf("[%s] Received connection from router", remoteAddr)

	// Wrap with TLS
	tlsConn := tls.Server(conn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("[%s] TLS handshake failed: %v", remoteAddr, err)
		return
	}
	defer tlsConn.Close()

	log.Printf("[%s] TLS handshake complete, SNI: %s", remoteAddr, tlsConn.ConnectionState().ServerName)

	// Get TCP_INFO from the underlying connection
	tcpInfo, err := getTCPInfo(conn)
	var tcpInfoStr string
	if err != nil {
		tcpInfoStr = fmt.Sprintf("Error getting TCP_INFO: %v", err)
		log.Printf("[%s] %s", remoteAddr, tcpInfoStr)
	} else {
		tcpInfoStr = fmt.Sprintf(
			"RTT: %.2fms, RTTVar: %.2fms, Cwnd: %d, Retransmits: %d, TotalRetrans: %d",
			float64(tcpInfo.RTT)/1000.0,
			float64(tcpInfo.RTTVar)/1000.0,
			tcpInfo.SndCwnd,
			tcpInfo.Retransmits,
			tcpInfo.TotalRetrans,
		)
		log.Printf("[%s] TCP_INFO: %s", remoteAddr, tcpInfoStr)
	}

	// Read HTTP request (simplified - just read until we see empty line)
	buf := make([]byte, 4096)
	n, err := tlsConn.Read(buf)
	if err != nil {
		log.Printf("[%s] Read error: %v", remoteAddr, err)
		return
	}
	log.Printf("[%s] Received %d bytes", remoteAddr, n)

	// Send HTTP response with TCP_INFO
	response := fmt.Sprintf(`HTTP/1.1 200 OK
Content-Type: text/plain
Connection: close

SNI Router Backend: %s
Remote Address: %s
TLS Version: 0x%04x
Cipher Suite: 0x%04x
SNI: %s

TCP_INFO (from real socket):
%s

This proves the backend has access to the original TCP socket!
`, serviceName, remoteAddr, tlsConn.ConnectionState().Version, tlsConn.ConnectionState().CipherSuite, tlsConn.ConnectionState().ServerName, tcpInfoStr)

	if _, err := tlsConn.Write([]byte(response)); err != nil {
		log.Printf("[%s] Write error: %v", remoteAddr, err)
	}

	log.Printf("[%s] Response sent", remoteAddr)
}

func main() {
	flag.Parse()

	// Load TLS certificate
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("Failed to load TLS certificate: %v", err)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}

	// Remove any existing socket file
	os.Remove(*socketPath)

	// Create the Unix socket listener
	listener, err := fdpass.Listen(*socketPath)
	if err != nil {
		log.Fatalf("Failed to listen on Unix socket: %v", err)
	}
	defer listener.Close()

	// Only the socket's owner and group may connect. The peer-credential
	// check in receive is the second line of defence.
	if err := os.Chmod(*socketPath, os.FileMode(*socketMode)); err != nil {
		log.Fatalf("Failed to chmod socket: %v", err)
	}

	log.Printf("Backend '%s' listening on %s", *name, *socketPath)

	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}

		go handleConnection(conn, tlsConfig, *name)
	}
}
