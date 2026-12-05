// Router is an SNI-based TCP router that passes file descriptors to backends.
package main

import (
	"errors"
	"flag"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/roberto/sni-routing/internal/fdpass"
	"github.com/roberto/sni-routing/internal/sniparser"
)

var (
	listen         = flag.String("listen", ":443", "Address to listen on")
	routesFlag     = flag.String("routes", "", "Comma-separated sni=socket mappings (e.g., app1.example.com=/run/sni/app1.sock)")
	defaultRoute   = flag.String("default", "", "Default backend socket for unmatched or missing SNI")
	helloTimeout   = flag.Duration("hello-timeout", 10*time.Second, "How long to wait for a complete TLS ClientHello")
	handoffTimeout = flag.Duration("handoff-timeout", 5*time.Second, "How long to wait for a backend to take a connection")
)

type Router struct {
	routes       map[string]string
	defaultRoute string
	mu           sync.RWMutex
}

func NewRouter(routes map[string]string, defaultRoute string) *Router {
	return &Router{
		routes:       routes,
		defaultRoute: defaultRoute,
	}
}

func (r *Router) GetBackend(sni string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if sock, ok := r.routes[strings.ToLower(sni)]; ok {
		return sock
	}
	return r.defaultRoute
}

func parseRoutes(routesStr string) map[string]string {
	routes := make(map[string]string)
	if routesStr == "" {
		return routes
	}

	pairs := strings.Split(routesStr, ",")
	for _, pair := range pairs {
		parts := strings.SplitN(strings.TrimSpace(pair), "=", 2)
		if len(parts) == 2 {
			sni := strings.ToLower(strings.TrimSpace(parts[0]))
			sock := strings.TrimSpace(parts[1])
			routes[sni] = sock
			log.Printf("Route: %s -> %s", sni, sock)
		}
	}
	return routes
}

func handleConnection(conn *net.TCPConn, router *Router) {
	defer conn.Close()

	remoteAddr := conn.RemoteAddr().String()

	// Peek at the TLS ClientHello to extract SNI. A ClientHello without a
	// server name is not an error: it goes to the default backend.
	sni, err := sniparser.PeekSNI(conn, *helloTimeout)
	if err != nil && !errors.Is(err, sniparser.ErrNoSNI) {
		log.Printf("[%s] Failed to parse SNI: %v", remoteAddr, err)
		return
	}

	log.Printf("[%s] SNI: %q", remoteAddr, sni)

	// Look up the backend socket
	backendSock := router.GetBackend(sni)
	if backendSock == "" {
		log.Printf("[%s] No backend for SNI: %q", remoteAddr, sni)
		return
	}

	log.Printf("[%s] Routing to backend: %s", remoteAddr, backendSock)

	// Connect to the backend's Unix socket
	unixConn, err := fdpass.Dial(backendSock, *handoffTimeout)
	if err != nil {
		log.Printf("[%s] Failed to connect to backend: %v", remoteAddr, err)
		return
	}
	defer unixConn.Close()
	unixConn.SetDeadline(time.Now().Add(*handoffTimeout))

	// Pass the TCP connection fd to the backend
	if err := fdpass.SendFD(unixConn, conn); err != nil {
		log.Printf("[%s] Failed to send fd: %v", remoteAddr, err)
		return
	}

	// The backend owns the connection now. Returning closes our descriptor
	// only; the socket stays open for as long as the backend holds its own.
	log.Printf("[%s] Connection handed off to backend", remoteAddr)
}

func main() {
	flag.Parse()

	routes := parseRoutes(*routesFlag)
	router := NewRouter(routes, *defaultRoute)

	if len(routes) == 0 && *defaultRoute == "" {
		log.Fatal("No routes configured. Use -routes or -default")
	}

	addr, err := net.ResolveTCPAddr("tcp", *listen)
	if err != nil {
		log.Fatalf("Invalid listen address: %v", err)
	}

	listener, err := net.ListenTCP("tcp", addr)
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}
	defer listener.Close()

	log.Printf("SNI router listening on %s", *listen)

	for {
		conn, err := listener.AcceptTCP()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}

		go handleConnection(conn, router)
	}
}
