// Command gateway is the public entry point of the Transitous MCP server on
// Fly.io.
//
// It serves the OAuth endpoints from oauth.go (shared with other private MCP servers)
// and forwards authorized /mcp requests to the Node MCP server,
// which listens only on 127.0.0.1. The gateway removes the bearer token
// before it forwards a request, so the Python server never sees it.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"
)

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func jsonResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// newUpstreamProxy forwards requests to the Node MCP server.
//
// SetURL also sets the outbound Host header to the upstream host.
// FlushInterval -1 sends streamed responses at once.
func newUpstreamProxy(upstream *url.URL) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Header.Del("Authorization")
			r.Out.Header.Del("Cookie")
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("[PROXY] upstream error: %v", err)
			jsonError(w, "transit server is not available", http.StatusBadGateway)
		},
	}
}

// handleRoot answers the Fly.io health check on "/" and returns 404 for
// every other unknown path.
func handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	jsonResponse(w, map[string]string{"status": "ok", "service": "transitous-mcp"})
}

func main() {
	// Fail closed: the gateway does not start without valid OAuth settings.
	oauthCfg, err := loadOAuthConfigFromEnv()
	if err != nil {
		log.Fatalf("OAuth configuration: %v", err)
	}

	upstream, err := url.Parse(envOr("UPSTREAM_URL", "http://127.0.0.1:3000"))
	if err != nil || upstream.Host == "" {
		log.Fatalf("UPSTREAM_URL is not a valid URL")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleRoot)
	mux.Handle("/mcp", newOAuthServer(oauthCfg).register(mux, newUpstreamProxy(upstream)))

	addr := ":" + envOr("PORT", "8080")
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("gateway listening on %s, upstream %s", addr, upstream)
	log.Fatal(srv.ListenAndServe())
}
