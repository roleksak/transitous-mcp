package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	testOwnerPassword = "correct-horse-battery-staple"
	testRedirectURI   = "https://claude.ai/api/mcp/auth_callback"
	testVerifier      = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXkdBjftJeZ4CVP"
)

type oauthTestEnv struct {
	t      *testing.T
	srv    *httptest.Server
	oauth  *oauthServer
	client *http.Client
}

func newOAuthTestEnv(t *testing.T) *oauthTestEnv {
	t.Helper()
	env := &oauthTestEnv{t: t}
	mux := http.NewServeMux()
	env.srv = httptest.NewServer(mux)
	t.Cleanup(env.srv.Close)

	cfg := &oauthConfig{
		BaseURL:       env.srv.URL,
		OwnerPassword: testOwnerPassword,
		SigningKey:    []byte("0123456789abcdef0123456789abcdef"),
		RedirectURIs:  defaultRedirectURIs,
		AllowLoopback: false,
	}
	env.oauth = newOAuthServer(cfg)
	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "mcp-ok")
	})
	mux.Handle("/mcp", env.oauth.register(mux, protected))

	env.client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return env
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (e *oauthTestEnv) registerClient(redirect string) (int, map[string]any) {
	body := `{"client_name":"test","redirect_uris":["` + redirect + `"]}`
	resp, err := e.client.Post(e.srv.URL+"/register", "application/json", strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e *oauthTestEnv) authorize(clientID, password string) *http.Response {
	form := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {testRedirectURI},
		"state":                 {"xyz"},
		"code_challenge":        {pkceChallenge(testVerifier)},
		"code_challenge_method": {"S256"},
		"resource":              {e.srv.URL + "/mcp"},
		"password":              {password},
		"action":                {"allow"},
	}
	resp, err := e.client.PostForm(e.srv.URL+"/authorize", form)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func (e *oauthTestEnv) token(form url.Values) (int, map[string]any) {
	resp, err := e.client.PostForm(e.srv.URL+"/token", form)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e *oauthTestEnv) callMCP(token string) *http.Response {
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/mcp", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp
}

// fullFlow registers a client and returns its ID and a token response.
func (e *oauthTestEnv) fullFlow() (string, map[string]any) {
	status, reg := e.registerClient(testRedirectURI)
	if status != http.StatusCreated {
		e.t.Fatalf("register status = %d, body = %v", status, reg)
	}
	clientID := reg["client_id"].(string)

	resp := e.authorize(clientID, testOwnerPassword)
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize status = %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("state") != "xyz" || loc.Query().Get("code") == "" {
		e.t.Fatalf("bad redirect: %s", loc)
	}

	status, tok := e.token(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {testRedirectURI},
		"client_id":     {clientID},
		"code_verifier": {testVerifier},
		"resource":      {e.srv.URL + "/mcp"},
	})
	if status != http.StatusOK {
		e.t.Fatalf("token status = %d, body = %v", status, tok)
	}
	return clientID, tok
}

func TestOAuthMetadata(t *testing.T) {
	env := newOAuthTestEnv(t)
	resp, err := http.Get(env.srv.URL + "/.well-known/oauth-protected-resource")
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	json.NewDecoder(resp.Body).Decode(&meta)
	resp.Body.Close()
	if meta["resource"] != env.srv.URL+"/mcp" {
		t.Fatalf("resource = %v", meta["resource"])
	}

	resp, err = http.Get(env.srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	json.NewDecoder(resp.Body).Decode(&meta)
	resp.Body.Close()
	if meta["token_endpoint"] != env.srv.URL+"/token" {
		t.Fatalf("token_endpoint = %v", meta["token_endpoint"])
	}
}

func TestMCPRequiresToken(t *testing.T) {
	env := newOAuthTestEnv(t)
	resp := env.callMCP("")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("missing resource_metadata in WWW-Authenticate: %q", resp.Header.Get("WWW-Authenticate"))
	}

	resp = env.callMCP("not-a-token")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status with garbage token = %d, want 401", resp.StatusCode)
	}
}

func TestOAuthFullFlowAndRefresh(t *testing.T) {
	env := newOAuthTestEnv(t)
	clientID, tok := env.fullFlow()

	resp := env.callMCP(tok["access_token"].(string))
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "mcp-ok" {
		t.Fatalf("mcp call status = %d body = %q", resp.StatusCode, body)
	}

	// A refresh token must not work as an access token.
	resp = env.callMCP(tok["refresh_token"].(string))
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("refresh token accepted as access token")
	}

	status, refreshed := env.token(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tok["refresh_token"].(string)},
		"client_id":     {clientID},
	})
	if status != http.StatusOK || refreshed["access_token"] == "" {
		t.Fatalf("refresh status = %d body = %v", status, refreshed)
	}
}

func TestOAuthCodeIsSingleUse(t *testing.T) {
	env := newOAuthTestEnv(t)
	_, reg := env.registerClient(testRedirectURI)
	clientID := reg["client_id"].(string)
	resp := env.authorize(clientID, testOwnerPassword)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {testRedirectURI},
		"client_id":     {clientID},
		"code_verifier": {testVerifier},
	}
	if status, _ := env.token(form); status != http.StatusOK {
		t.Fatalf("first exchange status = %d", status)
	}
	if status, _ := env.token(form); status != http.StatusBadRequest {
		t.Fatalf("second exchange status = %d, want 400", status)
	}
}

func TestOAuthRejectsBadPKCE(t *testing.T) {
	env := newOAuthTestEnv(t)
	_, reg := env.registerClient(testRedirectURI)
	clientID := reg["client_id"].(string)
	resp := env.authorize(clientID, testOwnerPassword)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	status, _ := env.token(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {testRedirectURI},
		"client_id":     {clientID},
		"code_verifier": {strings.Repeat("x", 50)},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", status)
	}
}

func TestOAuthRejectsUnknownRedirect(t *testing.T) {
	env := newOAuthTestEnv(t)
	status, _ := env.registerClient("https://evil.example.com/callback")
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", status)
	}
	status, _ = env.registerClient("http://localhost:1234/callback")
	if status != http.StatusBadRequest {
		t.Fatalf("loopback accepted while AllowLoopback is false")
	}
}

func TestOAuthWrongPasswordAndLockout(t *testing.T) {
	env := newOAuthTestEnv(t)
	_, reg := env.registerClient(testRedirectURI)
	clientID := reg["client_id"].(string)

	for i := 0; i < maxLoginFailures; i++ {
		if resp := env.authorize(clientID, "wrong-password"); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i, resp.StatusCode)
		}
	}
	// The correct password is refused while the lockout is active.
	if resp := env.authorize(clientID, testOwnerPassword); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status during lockout = %d, want 429", resp.StatusCode)
	}

	env.oauth.now = func() time.Time { return time.Now().Add(loginLockout + time.Minute) }
	if resp := env.authorize(clientID, testOwnerPassword); resp.StatusCode != http.StatusFound {
		t.Fatalf("status after lockout = %d, want 302", resp.StatusCode)
	}
}

func TestOAuthExpiredAccessToken(t *testing.T) {
	env := newOAuthTestEnv(t)
	_, tok := env.fullFlow()
	env.oauth.now = func() time.Time { return time.Now().Add(accessTokenTTL + time.Minute) }
	resp := env.callMCP(tok["access_token"].(string))
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired token status = %d, want 401", resp.StatusCode)
	}
}

func TestOAuthTokenFromOtherKeyIsRejected(t *testing.T) {
	env := newOAuthTestEnv(t)
	_, tok := env.fullFlow()
	env.oauth.cfg.SigningKey = []byte("another-signing-key-another-signing-key")
	resp := env.callMCP(tok["access_token"].(string))
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token signed with old key accepted")
	}
}

func TestOAuthConfigValidation(t *testing.T) {
	good := oauthConfig{
		BaseURL:       "https://x.fly.dev",
		OwnerPassword: testOwnerPassword,
		SigningKey:    []byte("0123456789abcdef0123456789abcdef"),
	}
	if err := good.validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for name, mutate := range map[string]func(*oauthConfig){
		"no base url":    func(c *oauthConfig) { c.BaseURL = "" },
		"http base url":  func(c *oauthConfig) { c.BaseURL = "http://x.fly.dev" },
		"base url path":  func(c *oauthConfig) { c.BaseURL = "https://x.fly.dev/mcp" },
		"short password": func(c *oauthConfig) { c.OwnerPassword = "short" },
		"short key":      func(c *oauthConfig) { c.SigningKey = []byte("short") },
	} {
		c := good
		mutate(&c)
		if err := c.validate(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestGeminiRedirects(t *testing.T) {
	s := &oauthServer{cfg: &oauthConfig{AllowGemini: true}}
	for _, uri := range []string{
		"https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-b3d4",
		"https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_custom-mcp-b3d4",
		"https://oauth-redirect-test.googleusercontent.com/r/x",
		"https://oauth-redirect-sandbox.googleusercontent.com/a/user_bound_custom-mcp-b3d4",
	} {
		if !s.redirectAllowed(uri) {
			t.Errorf("Gemini redirect rejected: %s", uri)
		}
	}
	for _, uri := range []string{
		"http://oauth-redirect.googleusercontent.com/r/x",
		"https://oauth-redirect.evil.com/r/x",
		"https://oauth-redirect.googleusercontent.com:8443/r/x",
		"https://evil.oauth-redirect.googleusercontent.com/r/x",
		"https://oauth-redirect.googleusercontent.com.evil.com/r/x",
		"https://user@oauth-redirect.googleusercontent.com/r/x",
		"https://oauth-redirect.googleusercontent.com/r/x#frag",
	} {
		if s.redirectAllowed(uri) {
			t.Errorf("bad redirect accepted: %s", uri)
		}
	}
	s.cfg.AllowGemini = false
	if s.redirectAllowed("https://oauth-redirect.googleusercontent.com/r/x") {
		t.Errorf("Gemini redirect accepted while AllowGemini is false")
	}
}
