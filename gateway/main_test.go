package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestProxyForwardsWithoutToken checks that the proxy rewrites the Host
// header to the upstream host and drops the bearer token and cookies.
func TestProxyForwardsWithoutToken(t *testing.T) {
	var gotHost, gotAuth, gotCookie, gotPath, gotBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	front := httptest.NewServer(newUpstreamProxy(u))
	defer front.Close()

	req, _ := http.NewRequest(http.MethodPost, front.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0"}`))
	req.Host = "transit.fly.dev"
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Cookie", "a=b")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "upstream-ok" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if gotHost != u.Host {
		t.Errorf("Host = %q, want %q", gotHost, u.Host)
	}
	if gotAuth != "" || gotCookie != "" {
		t.Errorf("Authorization %q or Cookie %q was forwarded", gotAuth, gotCookie)
	}
	if gotPath != "/mcp" || gotBody != `{"jsonrpc":"2.0"}` {
		t.Errorf("path %q body %q", gotPath, gotBody)
	}
}

// TestProxyUpstreamDown returns 502 when the Node server does not answer.
func TestProxyUpstreamDown(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	front := httptest.NewServer(newUpstreamProxy(u))
	defer front.Close()

	resp, err := http.Post(front.URL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
}

func TestRootHealthAndNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(handleRoot))
	defer srv.Close()

	for path, want := range map[string]int{"/": http.StatusOK, "/nope": http.StatusNotFound} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", path, resp.StatusCode, want)
		}
	}
}
