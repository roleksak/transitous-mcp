package main

// oauth.go adds a minimal single-user OAuth 2.1 authorization server that
// protects the /mcp endpoint. It follows the MCP authorization spec, so
// Claude.ai custom connectors can connect to it:
//
//   - RFC 9728 protected resource metadata
//   - RFC 8414 authorization server metadata
//   - RFC 7591 dynamic client registration
//   - Authorization code grant with PKCE (S256 only) and refresh tokens
//
// The server has exactly one user: the owner. The owner proves identity on
// the /authorize page with OAUTH_OWNER_PASSWORD.
//
// Client IDs, access tokens and refresh tokens are stateless: each one is a
// JSON payload signed with HMAC-SHA256 and OAUTH_SIGNING_KEY. Nothing has to
// be stored on disk. To revoke every client and token, rotate
// OAUTH_SIGNING_KEY. Authorization codes live in memory for a few minutes and
// can be used once.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	gosync "sync"
	"time"
)

const (
	accessTokenTTL         = time.Hour
	refreshTokenTTL        = 30 * 24 * time.Hour
	authCodeTTL            = 5 * time.Minute
	maxLoginFailures       = 5
	loginLockout           = 15 * time.Minute
	minOwnerPasswordLength = 16
	minSigningKeyLength    = 32
	maxOAuthBodyBytes      = 64 << 10
)

// oauthScope is the only OAuth scope. OAUTH_SCOPE can change it.
var oauthScope = envOr("OAUTH_SCOPE", "transit")

// resourceName is shown to OAuth clients. MCP_RESOURCE_NAME can change it.
var resourceName = envOr("MCP_RESOURCE_NAME", "Transitous MCP")

// defaultRedirectURIs are the OAuth callback URLs of Claude.ai and Claude.com.
var defaultRedirectURIs = []string{
	"https://claude.ai/api/mcp/auth_callback",
	"https://claude.com/api/mcp/auth_callback",
}

type oauthConfig struct {
	// BaseURL is the public origin of this server, for example
	// https://my-app.fly.dev. It has no trailing slash.
	BaseURL       string
	OwnerPassword string
	SigningKey    []byte
	// RedirectURIs is the exact-match allowlist for client redirect URIs.
	RedirectURIs []string
	// AllowLoopback also allows http://localhost and http://127.0.0.1
	// redirect URIs on any port (used by desktop and CLI clients).
	AllowLoopback bool
	// AllowGemini also allows the OAuth callbacks of custom apps in the
	// Gemini app (https://oauth-redirect[-variant].googleusercontent.com/...).
	// Gemini uses several paths too (/r/..., /a/...), so any path is allowed.
	// Gemini registers several variants of the host at the same time.
	AllowGemini bool
}

// loadOAuthConfigFromEnv reads the OAuth settings. It returns an error when a
// required value is missing or too weak, so that the server fails closed.
func loadOAuthConfigFromEnv() (*oauthConfig, error) {
	cfg := &oauthConfig{
		BaseURL:       strings.TrimRight(os.Getenv("PUBLIC_BASE_URL"), "/"),
		OwnerPassword: os.Getenv("OAUTH_OWNER_PASSWORD"),
		SigningKey:    []byte(os.Getenv("OAUTH_SIGNING_KEY")),
		RedirectURIs:  append([]string{}, defaultRedirectURIs...),
		AllowLoopback: os.Getenv("OAUTH_ALLOW_LOOPBACK_REDIRECTS") != "false",
		AllowGemini:   os.Getenv("OAUTH_ALLOW_GEMINI_REDIRECTS") != "false",
	}
	for _, uri := range strings.Split(os.Getenv("OAUTH_EXTRA_REDIRECT_URIS"), ",") {
		if uri = strings.TrimSpace(uri); uri != "" {
			cfg.RedirectURIs = append(cfg.RedirectURIs, uri)
		}
	}
	return cfg, cfg.validate()
}

func (c *oauthConfig) validate() error {
	u, err := url.Parse(c.BaseURL)
	if c.BaseURL == "" || err != nil || u.Host == "" || u.Path != "" {
		return errors.New("PUBLIC_BASE_URL must be set to the public origin, for example https://my-app.fly.dev")
	}
	if u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
		return errors.New("PUBLIC_BASE_URL must use https (http is allowed only for localhost)")
	}
	if len(c.OwnerPassword) < minOwnerPasswordLength {
		return fmt.Errorf("OAUTH_OWNER_PASSWORD must have at least %d characters", minOwnerPasswordLength)
	}
	if len(c.SigningKey) < minSigningKeyLength {
		return fmt.Errorf("OAUTH_SIGNING_KEY must have at least %d characters", minSigningKeyLength)
	}
	return nil
}

func (c *oauthConfig) resourceURL() string { return c.BaseURL + "/mcp" }

func (c *oauthConfig) resourceMetadataURL() string {
	return c.BaseURL + "/.well-known/oauth-protected-resource"
}

// ---------------------------------------------------------------------------
// Signed tokens
// ---------------------------------------------------------------------------

type tokenClaims struct {
	Type         string   `json:"typ"`
	ClientID     string   `json:"cid,omitempty"`
	Audience     string   `json:"aud,omitempty"`
	RedirectURIs []string `json:"ru,omitempty"`
	IssuedAt     int64    `json:"iat"`
	ExpiresAt    int64    `json:"exp,omitempty"`
	Nonce        string   `json:"n"`
}

const (
	tokenTypeClient  = "client"
	tokenTypeAccess  = "access"
	tokenTypeRefresh = "refresh"
)

func (s *oauthServer) sign(c tokenClaims) (string, error) {
	c.Nonce = randomString(12)
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	p := base64.RawURLEncoding.EncodeToString(payload)
	return p + "." + base64.RawURLEncoding.EncodeToString(s.mac(p)), nil
}

func (s *oauthServer) mac(payload string) []byte {
	m := hmac.New(sha256.New, s.cfg.SigningKey)
	m.Write([]byte("transitous-mcp/v1." + payload))
	return m.Sum(nil)
}

// verify checks the signature, the token type and the expiry time.
func (s *oauthServer) verify(token, wantType string) (*tokenClaims, error) {
	p, sig, ok := strings.Cut(token, ".")
	if !ok {
		return nil, errors.New("malformed token")
	}
	gotMAC, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(gotMAC, s.mac(p)) {
		return nil, errors.New("bad signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return nil, errors.New("malformed token")
	}
	var c tokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, errors.New("malformed token")
	}
	if c.Type != wantType {
		return nil, errors.New("wrong token type")
	}
	if c.ExpiresAt != 0 && s.now().Unix() >= c.ExpiresAt {
		return nil, errors.New("token expired")
	}
	return &c, nil
}

// ---------------------------------------------------------------------------
// Server state
// ---------------------------------------------------------------------------

type authCode struct {
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Resource      string
	ExpiresAt     time.Time
}

type oauthServer struct {
	cfg *oauthConfig
	now func() time.Time

	mu            gosync.Mutex
	codes         map[string]authCode
	failures      []time.Time
	lockedUntil   time.Time
	loginTemplate *template.Template
}

func newOAuthServer(cfg *oauthConfig) *oauthServer {
	return &oauthServer{
		cfg:           cfg,
		now:           time.Now,
		codes:         make(map[string]authCode),
		loginTemplate: template.Must(template.New("login").Parse(loginPageHTML)),
	}
}

// register adds the OAuth endpoints to mux and returns the /mcp handler
// wrapped with bearer token validation.
func (s *oauthServer) register(mux *http.ServeMux, mcpHandler http.Handler) http.Handler {
	mux.HandleFunc("/.well-known/oauth-protected-resource", s.handleProtectedResourceMetadata)
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", s.handleProtectedResourceMetadata)
	mux.HandleFunc("/.well-known/oauth-authorization-server", s.handleAuthServerMetadata)
	mux.HandleFunc("/register", s.handleRegister)
	mux.HandleFunc("/authorize", s.handleAuthorize)
	mux.HandleFunc("/token", s.handleToken)
	return s.requireBearer(mcpHandler)
}

// ---------------------------------------------------------------------------
// Metadata endpoints
// ---------------------------------------------------------------------------

func (s *oauthServer) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	jsonResponse(w, map[string]any{
		"resource":                 s.cfg.resourceURL(),
		"authorization_servers":    []string{s.cfg.BaseURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{oauthScope},
		"resource_name":            resourceName,
	})
}

func (s *oauthServer) handleAuthServerMetadata(w http.ResponseWriter, r *http.Request) {
	jsonResponse(w, map[string]any{
		"issuer":                                s.cfg.BaseURL,
		"authorization_endpoint":                s.cfg.BaseURL + "/authorize",
		"token_endpoint":                        s.cfg.BaseURL + "/token",
		"registration_endpoint":                 s.cfg.BaseURL + "/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post", "client_secret_basic"},
		"scopes_supported":                      []string{oauthScope},
	})
}

// ---------------------------------------------------------------------------
// Dynamic client registration (RFC 7591)
// ---------------------------------------------------------------------------

func (s *oauthServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	var req struct {
		RedirectURIs            []string `json:"redirect_uris"`
		ClientName              string   `json:"client_name"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON body")
		return
	}
	if len(req.RedirectURIs) == 0 {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris is required")
		return
	}
	for _, uri := range req.RedirectURIs {
		if !s.redirectAllowed(uri) {
			log.Printf("[OAUTH] registration rejected: redirect URI not allowed: %q (all requested: %q)", uri, req.RedirectURIs)
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect URI is not allowed: "+uri)
			return
		}
	}
	authMethod := req.TokenEndpointAuthMethod
	switch authMethod {
	case "":
		authMethod = "none"
	case "none", "client_secret_post", "client_secret_basic":
	default:
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}

	now := s.now()
	clientID, err := s.sign(tokenClaims{Type: tokenTypeClient, RedirectURIs: req.RedirectURIs, IssuedAt: now.Unix()})
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "could not create client")
		return
	}
	resp := map[string]any{
		"client_id":                  clientID,
		"client_id_issued_at":        now.Unix(),
		"client_name":                req.ClientName,
		"redirect_uris":              req.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": authMethod,
	}
	if authMethod != "none" {
		resp["client_secret"] = s.clientSecret(clientID)
		resp["client_secret_expires_at"] = 0
	}
	log.Printf("[OAUTH] client registered: name=%q", req.ClientName)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(resp)
}

// clientSecret derives the secret of a confidential client from its ID, so it
// does not have to be stored.
func (s *oauthServer) clientSecret(clientID string) string {
	return base64.RawURLEncoding.EncodeToString(s.mac("client-secret." + clientID))
}

func (s *oauthServer) redirectAllowed(uri string) bool {
	for _, allowed := range s.cfg.RedirectURIs {
		if uri == allowed {
			return true
		}
	}
	u, err := url.Parse(uri)
	if err != nil || u.User != nil || u.Fragment != "" {
		return false
	}
	if s.cfg.AllowGemini && isGeminiRedirect(u) {
		return true
	}
	return s.cfg.AllowLoopback && u.Scheme == "http" && isLoopbackHost(u.Hostname())
}

// geminiRedirectHost matches oauth-redirect.googleusercontent.com and its
// variants such as oauth-redirect-sandbox.googleusercontent.com.
var geminiRedirectHost = regexp.MustCompile(`^oauth-redirect(-[a-z0-9]+)?\.googleusercontent\.com$`)

func isGeminiRedirect(u *url.URL) bool {
	return u.Scheme == "https" && u.Port() == "" && geminiRedirectHost.MatchString(u.Host)
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// ---------------------------------------------------------------------------
// Authorization endpoint
// ---------------------------------------------------------------------------

type authorizeRequest struct {
	ClientID      string
	RedirectURI   string
	State         string
	CodeChallenge string
	Scope         string
	Resource      string
}

func (s *oauthServer) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	setLoginPageHeaders(w)
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxOAuthBodyBytes)
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	req := authorizeRequest{
		ClientID:      r.Form.Get("client_id"),
		RedirectURI:   r.Form.Get("redirect_uri"),
		State:         r.Form.Get("state"),
		CodeChallenge: r.Form.Get("code_challenge"),
		Scope:         r.Form.Get("scope"),
		Resource:      r.Form.Get("resource"),
	}

	// The client and the redirect URI must be valid before we redirect
	// anywhere. Otherwise we show an error page (RFC 6749 section 4.1.2.1).
	client, err := s.verify(req.ClientID, tokenTypeClient)
	if err != nil {
		http.Error(w, "unknown client", http.StatusBadRequest)
		return
	}
	if !contains(client.RedirectURIs, req.RedirectURI) {
		http.Error(w, "redirect_uri does not match the registered client", http.StatusBadRequest)
		return
	}

	if r.Form.Get("response_type") != "code" {
		redirectError(w, r, req, "unsupported_response_type", "response_type must be code")
		return
	}
	if req.CodeChallenge == "" || r.Form.Get("code_challenge_method") != "S256" {
		redirectError(w, r, req, "invalid_request", "PKCE with code_challenge_method S256 is required")
		return
	}
	if req.Resource != "" && req.Resource != s.cfg.resourceURL() {
		redirectError(w, r, req, "invalid_target", "unknown resource")
		return
	}

	if r.Method != http.MethodPost {
		s.renderLogin(w, req, "")
		return
	}

	if r.Form.Get("action") == "deny" {
		redirectError(w, r, req, "access_denied", "the owner denied access")
		return
	}
	if wait := s.lockoutRemaining(); wait > 0 {
		w.WriteHeader(http.StatusTooManyRequests)
		s.renderLogin(w, req, fmt.Sprintf("Too many failed attempts. Try again in %d minutes.", int(wait.Minutes())+1))
		return
	}
	if !s.checkPassword(r.Form.Get("password")) {
		log.Printf("[OAUTH] failed owner login from %s", clientIP(r))
		w.WriteHeader(http.StatusUnauthorized)
		s.renderLogin(w, req, "Wrong password.")
		return
	}

	code := randomString(32)
	s.mu.Lock()
	s.pruneCodesLocked()
	s.codes[code] = authCode{
		ClientID:      req.ClientID,
		RedirectURI:   req.RedirectURI,
		CodeChallenge: req.CodeChallenge,
		Resource:      req.Resource,
		ExpiresAt:     s.now().Add(authCodeTTL),
	}
	s.mu.Unlock()

	log.Printf("[OAUTH] owner approved access")
	q := url.Values{"code": {code}}
	if req.State != "" {
		q.Set("state", req.State)
	}
	http.Redirect(w, r, appendQuery(req.RedirectURI, q), http.StatusFound)
}

func (s *oauthServer) checkPassword(got string) bool {
	// Hash both values first, so the comparison takes the same time for
	// every input length.
	a := sha256.Sum256([]byte(got))
	b := sha256.Sum256([]byte(s.cfg.OwnerPassword))
	ok := subtle.ConstantTimeCompare(a[:], b[:]) == 1

	s.mu.Lock()
	defer s.mu.Unlock()
	if ok {
		s.failures = nil
		return true
	}
	now := s.now()
	recent := s.failures[:0]
	for _, t := range s.failures {
		if now.Sub(t) < loginLockout {
			recent = append(recent, t)
		}
	}
	s.failures = append(recent, now)
	if len(s.failures) >= maxLoginFailures {
		s.lockedUntil = now.Add(loginLockout)
		s.failures = nil
		log.Printf("[OAUTH] owner login locked for %s after %d failures", loginLockout, maxLoginFailures)
	}
	return false
}

func (s *oauthServer) lockoutRemaining() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lockedUntil.Sub(s.now())
}

func (s *oauthServer) pruneCodesLocked() {
	now := s.now()
	for k, c := range s.codes {
		if now.After(c.ExpiresAt) {
			delete(s.codes, k)
		}
	}
}

func (s *oauthServer) renderLogin(w http.ResponseWriter, req authorizeRequest, message string) {
	if err := s.loginTemplate.Execute(w, map[string]any{
		"Req":     req,
		"Message": message,
		"Host":    s.cfg.BaseURL,
	}); err != nil {
		log.Printf("[OAUTH] render login page: %v", err)
	}
}

func setLoginPageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	// form-action is not limited, because the login form redirects to the
	// client callback after a successful POST.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
}

func redirectError(w http.ResponseWriter, r *http.Request, req authorizeRequest, code, desc string) {
	q := url.Values{"error": {code}, "error_description": {desc}}
	if req.State != "" {
		q.Set("state", req.State)
	}
	http.Redirect(w, r, appendQuery(req.RedirectURI, q), http.StatusFound)
}

func appendQuery(rawURL string, q url.Values) string {
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	return rawURL + sep + q.Encode()
}

// ---------------------------------------------------------------------------
// Token endpoint
// ---------------------------------------------------------------------------

func (s *oauthServer) handleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthBodyBytes)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	clientID, secret, hasBasic := r.BasicAuth()
	if !hasBasic {
		clientID = r.PostForm.Get("client_id")
		secret = r.PostForm.Get("client_secret")
	}
	if _, err := s.verify(clientID, tokenTypeClient); err != nil {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	}
	// Public clients send no secret and rely on PKCE. A client that sends a
	// secret must send the correct one.
	if secret != "" && !hmac.Equal([]byte(secret), []byte(s.clientSecret(clientID))) {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "bad client secret")
		return
	}

	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.exchangeCode(w, r, clientID)
	case "refresh_token":
		s.exchangeRefreshToken(w, r, clientID)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type is not supported")
	}
}

func (s *oauthServer) exchangeCode(w http.ResponseWriter, r *http.Request, clientID string) {
	codeValue := r.PostForm.Get("code")
	s.mu.Lock()
	code, ok := s.codes[codeValue]
	delete(s.codes, codeValue) // A code can be used once only.
	s.mu.Unlock()

	if !ok || s.now().After(code.ExpiresAt) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired code")
		return
	}
	if code.ClientID != clientID || code.RedirectURI != r.PostForm.Get("redirect_uri") {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "client or redirect_uri mismatch")
		return
	}
	if !verifyPKCE(r.PostForm.Get("code_verifier"), code.CodeChallenge) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}
	if res := r.PostForm.Get("resource"); res != "" && res != s.cfg.resourceURL() {
		oauthError(w, http.StatusBadRequest, "invalid_target", "unknown resource")
		return
	}
	s.issueTokens(w, clientID)
}

func (s *oauthServer) exchangeRefreshToken(w http.ResponseWriter, r *http.Request, clientID string) {
	claims, err := s.verify(r.PostForm.Get("refresh_token"), tokenTypeRefresh)
	if err != nil || claims.ClientID != clientID {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh token")
		return
	}
	s.issueTokens(w, clientID)
}

func (s *oauthServer) issueTokens(w http.ResponseWriter, clientID string) {
	now := s.now()
	access, err1 := s.sign(tokenClaims{
		Type: tokenTypeAccess, ClientID: clientID, Audience: s.cfg.resourceURL(),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(accessTokenTTL).Unix(),
	})
	refresh, err2 := s.sign(tokenClaims{
		Type: tokenTypeRefresh, ClientID: clientID, Audience: s.cfg.resourceURL(),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(refreshTokenTTL).Unix(),
	})
	if err1 != nil || err2 != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "could not issue tokens")
		return
	}
	jsonResponse(w, map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(accessTokenTTL.Seconds()),
		"refresh_token": refresh,
		"scope":         oauthScope,
	})
}

func verifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(want), []byte(challenge)) == 1
}

// ---------------------------------------------------------------------------
// Bearer token check for /mcp
// ---------------------------------------------------------------------------

func (s *oauthServer) requireBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			s.unauthorized(w, "")
			return
		}
		claims, err := s.verify(token, tokenTypeAccess)
		if err != nil || claims.Audience != s.cfg.resourceURL() {
			s.unauthorized(w, "invalid_token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *oauthServer) unauthorized(w http.ResponseWriter, errCode string) {
	challenge := fmt.Sprintf(`Bearer resource_metadata="%s", scope="%s"`, s.cfg.resourceMetadataURL(), oauthScope)
	if errCode != "" {
		challenge += fmt.Sprintf(`, error="%s"`, errCode)
	}
	w.Header().Set("WWW-Authenticate", challenge)
	jsonError(w, "unauthorized", http.StatusUnauthorized)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}

func randomString(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

// clientIP returns the client address. Fly.io puts it in Fly-Client-IP.
func clientIP(r *http.Request) string {
	if ip := r.Header.Get("Fly-Client-IP"); ip != "" {
		return ip
	}
	return r.RemoteAddr
}

const loginPageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Transitous MCP – sign in</title>
<style>
  body { font-family: -apple-system, system-ui, sans-serif; background: #f4f5f7; margin: 0; }
  main { max-width: 380px; margin: 12vh auto; background: #fff; padding: 28px; border-radius: 12px; box-shadow: 0 2px 12px rgba(0,0,0,.08); }
  h1 { font-size: 20px; margin: 0 0 8px; }
  p { color: #555; font-size: 14px; line-height: 1.4; }
  input[type=password] { width: 100%; box-sizing: border-box; padding: 10px; font-size: 16px; border: 1px solid #ccc; border-radius: 8px; }
  .row { display: flex; gap: 8px; margin-top: 16px; }
  button { flex: 1; padding: 10px; font-size: 15px; border-radius: 8px; border: 0; cursor: pointer; }
  .allow { background: #1b6ef3; color: #fff; }
  .deny { background: #e8e8ec; }
  .msg { color: #b00020; font-weight: 600; }
  code { font-size: 12px; word-break: break-all; }
</style>
</head>
<body>
<main>
  <h1>Allow access to your transit search?</h1>
  <p>An app wants to search public transport connections through <code>{{.Host}}</code>.</p>
  <p>Callback: <code>{{.Req.RedirectURI}}</code></p>
  {{if .Message}}<p class="msg">{{.Message}}</p>{{end}}
  <form method="post" action="/authorize">
    <input type="hidden" name="response_type" value="code">
    <input type="hidden" name="code_challenge_method" value="S256">
    <input type="hidden" name="client_id" value="{{.Req.ClientID}}">
    <input type="hidden" name="redirect_uri" value="{{.Req.RedirectURI}}">
    <input type="hidden" name="state" value="{{.Req.State}}">
    <input type="hidden" name="code_challenge" value="{{.Req.CodeChallenge}}">
    <input type="hidden" name="scope" value="{{.Req.Scope}}">
    <input type="hidden" name="resource" value="{{.Req.Resource}}">
    <label for="password">Owner password</label>
    <input type="password" id="password" name="password" autocomplete="current-password" autofocus>
    <div class="row">
      <button class="allow" type="submit" name="action" value="allow">Allow</button>
      <button class="deny" type="submit" name="action" value="deny">Deny</button>
    </div>
  </form>
</main>
</body>
</html>
`
