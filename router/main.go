// Router is an SNI-based TCP router that passes file descriptors to backends.
package main

import (
	"flag"
	"log"
	"net"
	"strings"
	"sync"

	"github.com/roberto/sni-routing/internal/fdpass"
	"github.com/roberto/sni-routing/internal/sniparser"
)

var (
	listen       = flag.String("listen", ":443", "Address to listen on")
	routesFlag   = flag.String("routes", "", "Comma-separated sni=socket mappings (e.g., app1.example.com=/run/sni/app1.sock)")
	defaultRoute = flag.String("default", "", "Default backend socket for unmatched SNI")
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

	if sock, ok := r.routes[sni]; ok {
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
			sni := strings.TrimSpace(parts[0])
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

	// Peek at the TLS ClientHello to extract SNI
	sni, err := sniparser.PeekSNI(conn)
	if err != nil {
		log.Printf("[%s] Failed to parse SNI: %v", remoteAddr, err)
		return
	}

	log.Printf("[%s] SNI: %s", remoteAddr, sni)

	// Look up the backend socket
	backendSock := router.GetBackend(sni)
	if backendSock == "" {
		log.Printf("[%s] No backend for SNI: %s", remoteAddr, sni)
		return
	}

	log.Printf("[%s] Routing to backend: %s", remoteAddr, backendSock)

	// Connect to the backend's Unix socket
	unixAddr, err := net.ResolveUnixAddr("unix", backendSock)
	if err != nil {
		log.Printf("[%s] Invalid backend socket path: %v", remoteAddr, err)
		return
	}

	unixConn, err := net.DialUnix("unix", nil, unixAddr)
	if err != nil {
		log.Printf("[%s] Failed to connect to backend: %v", remoteAddr, err)
		return
	}
	defer unixConn.Close()

	// Pass the TCP connection fd to the backend
	if err := fdpass.SendFD(unixConn, conn); err != nil {
		log.Printf("[%s] Failed to send fd: %v", remoteAddr, err)
		return
	}

	log.Printf("[%s] Connection handed off to backend", remoteAddr)

	// Wait for the backend to signal completion by closing the unix socket
	buf := make([]byte, 1)
	unixConn.Read(buf)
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
