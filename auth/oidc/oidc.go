// Package oidc is a core.Authenticator that authenticates devices via an
// interactive OIDC/OAuth2 browser login (the "log in with your IdP" experience).
//
// It builds directly on the device-approval flow: a joining node is recorded as
// pending and handed an AuthURL; when the user completes the browser login the
// node is approved (and its user is provisioned from the IdP identity), after
// which the node's next registration poll yields a session token.
//
//   node ──RegisterNode──▶ server ──Authenticate──▶ oidc: pending + AuthURL
//   user opens AuthURL ──▶ /oidc/login ──▶ IdP /authorize ──▶ /oidc/callback
//       callback: exchange code ▶ fetch userinfo ▶ CompleteFunc(approve+upsert user)
//   node ──RegisterNode (poll)──▶ server: node now approved ──▶ token
//
// Note: for clarity this uses the IdP's userinfo endpoint to read identity. A
// production deployment should additionally verify the id_token (JWT/JWKS).
package oidc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/bernardoforcillo/vpnx/core"
)

// CompleteFunc finalizes an interactive login: upsert the user identified by
// subject/display and approve the pending node with the given machine key. The
// server supplies this (see server.CompleteLogin).
type CompleteFunc func(ctx context.Context, networkID core.NetworkID, machineKey core.MachineKey, subject, display string) error

// Config configures the OIDC authenticator.
type Config struct {
	ClientID     string
	ClientSecret string
	// IdP endpoints.
	AuthURL     string
	TokenURL    string
	UserInfoURL string
	// Scopes defaults to openid, email, profile.
	Scopes []string
	// NetworkID is the network that OIDC-authenticated devices join.
	NetworkID core.NetworkID
	// BaseURL is this control server's externally reachable base
	// (scheme://host[:port]); the AuthURL handed to nodes and the OAuth
	// redirect_uri are built from it. May be set later with SetBaseURL.
	BaseURL string
	// LoginPath / CallbackPath are the server-side routes Handler mounts.
	LoginPath    string // default /oidc/login
	CallbackPath string // default /oidc/callback
}

// session tracks one pending interactive login, keyed by an opaque state value.
type session struct {
	machineKey core.MachineKey
	createdAt  time.Time
	// claimed is set the instant a callback begins processing this session, and
	// completed once it finishes successfully. Both guard against replaying the
	// same state/code (an OAuth callback may be used at most once).
	claimed   bool
	completed bool
}

// Authenticator implements core.Authenticator using OIDC.
type Authenticator struct {
	cfg   Config
	oauth oauth2.Config
	now   func() time.Time

	mu             sync.Mutex
	stateByMachine map[core.MachineKey]string
	sessions       map[string]*session
	tokens         map[core.Token]core.NodeIdentity
	complete       CompleteFunc
	httpClient     *http.Client
}

// Option configures an Authenticator.
type Option func(*Authenticator)

// WithClock overrides the time source (tests).
func WithClock(now func() time.Time) Option { return func(a *Authenticator) { a.now = now } }

// WithHTTPClient overrides the client used for server-side token/userinfo calls.
func WithHTTPClient(c *http.Client) Option { return func(a *Authenticator) { a.httpClient = c } }

// New builds an OIDC authenticator. Wire the completion hook with
// SetCompleteFunc (and BaseURL with SetBaseURL if not known at construction).
func New(cfg Config, opts ...Option) *Authenticator {
	if cfg.LoginPath == "" {
		cfg.LoginPath = "/oidc/login"
	}
	if cfg.CallbackPath == "" {
		cfg.CallbackPath = "/oidc/callback"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "email", "profile"}
	}
	a := &Authenticator{
		cfg:            cfg,
		now:            time.Now,
		httpClient:     http.DefaultClient,
		stateByMachine: make(map[core.MachineKey]string),
		sessions:       make(map[string]*session),
		tokens:         make(map[core.Token]core.NodeIdentity),
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     oauth2.Endpoint{AuthURL: cfg.AuthURL, TokenURL: cfg.TokenURL},
			RedirectURL:  cfg.BaseURL + cfg.CallbackPath,
			Scopes:       cfg.Scopes,
		},
	}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

var _ core.Authenticator = (*Authenticator)(nil)

// SetBaseURL sets this server's base URL (and thus the OAuth redirect_uri). Call
// it once the server's address is known.
func (a *Authenticator) SetBaseURL(base string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.BaseURL = base
	a.oauth.RedirectURL = base + a.cfg.CallbackPath
}

// SetCompleteFunc wires the approval hook (server.CompleteLogin).
func (a *Authenticator) SetCompleteFunc(fn CompleteFunc) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.complete = fn
}

// Handler returns the login + callback HTTP endpoints to mount on the server.
func (a *Authenticator) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(a.cfg.LoginPath, a.handleLogin)
	mux.HandleFunc(a.cfg.CallbackPath, a.handleCallback)
	return mux
}

// ── core.Authenticator ───────────────────────────────────────────────────────

// Authenticate records (or reuses) a pending login session for the node's
// machine key and returns an AuthURL for the user to open. It is idempotent per
// machine key, so a polling node keeps getting the same URL.
func (a *Authenticator) Authenticate(_ context.Context, req core.RegisterRequest) (core.AuthResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	state, ok := a.stateByMachine[req.MachineKey]
	if !ok {
		s, err := randomState()
		if err != nil {
			return core.AuthResult{}, err
		}
		state = s
		a.stateByMachine[req.MachineKey] = state
		a.sessions[state] = &session{machineKey: req.MachineKey, createdAt: a.now()}
	}

	authURL := a.cfg.BaseURL + a.cfg.LoginPath + "?state=" + url.QueryEscape(state)
	return core.AuthResult{
		NetworkID:        a.cfg.NetworkID,
		RequiresApproval: true, // the server ignores this for an already-approved node
		AuthURL:          authURL,
	}, nil
}

func (a *Authenticator) IssueToken(_ context.Context, node *core.Node) (core.Token, error) {
	tok, err := randomToken()
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tokens[tok] = core.NodeIdentity{NetworkID: node.NetworkID, NodeID: node.ID}
	return tok, nil
}

func (a *Authenticator) ValidateToken(_ context.Context, token core.Token) (core.NodeIdentity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.tokens[token]
	if !ok {
		return core.NodeIdentity{}, core.ErrUnauthenticated
	}
	return id, nil
}

func (a *Authenticator) RevokeToken(_ context.Context, token core.Token) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.tokens, token)
	return nil
}

// ── HTTP handlers ────────────────────────────────────────────────────────────

// handleLogin redirects the user's browser to the IdP with our state.
func (a *Authenticator) handleLogin(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	a.mu.Lock()
	sess := a.sessions[state]
	a.mu.Unlock()
	if sess == nil {
		http.Error(w, "unknown or expired login session", http.StatusBadRequest)
		return
	}
	if sess.claimed || sess.completed {
		http.Error(w, "login session already used", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, a.oauth.AuthCodeURL(state), http.StatusFound)
}

// handleCallback exchanges the IdP code, reads the identity, and approves the
// node via the completion hook.
func (a *Authenticator) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state, code := q.Get("state"), q.Get("code")

	// Atomically look up and CLAIM the session so a replayed or concurrent
	// callback bearing the same state cannot be processed more than once.
	a.mu.Lock()
	sess := a.sessions[state]
	complete := a.complete
	switch {
	case sess == nil:
		a.mu.Unlock()
		http.Error(w, "unknown login session", http.StatusBadRequest)
		return
	case complete == nil:
		a.mu.Unlock()
		http.Error(w, "login completion not wired", http.StatusInternalServerError)
		return
	case sess.claimed || sess.completed:
		a.mu.Unlock()
		http.Error(w, "login session already used", http.StatusBadRequest)
		return
	}
	sess.claimed = true
	machineKey := sess.machineKey
	a.mu.Unlock()

	ctx := context.WithValue(r.Context(), oauth2.HTTPClient, a.httpClient)
	tok, err := a.oauth.Exchange(ctx, code)
	if err != nil {
		a.consume(state, machineKey) // drop the session so a guessed code can't be retried
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	subject, display, err := a.fetchUserInfo(ctx, tok)
	if err != nil {
		a.consume(state, machineKey)
		http.Error(w, "userinfo failed", http.StatusBadGateway)
		return
	}
	if err := complete(r.Context(), a.cfg.NetworkID, machineKey, subject, display); err != nil {
		a.consume(state, machineKey)
		http.Error(w, "approval failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	a.mu.Lock()
	sess.completed = true
	a.mu.Unlock()

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("Device approved. You can close this window and return to the client."))
}

// consume removes a login session (on failure, or to retire a used one) so its
// state/code can never be replayed.
func (a *Authenticator) consume(state string, machineKey core.MachineKey) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, state)
	delete(a.stateByMachine, machineKey)
}

// fetchUserInfo reads the OIDC userinfo endpoint for the subject/display name.
func (a *Authenticator) fetchUserInfo(ctx context.Context, tok *oauth2.Token) (subject, display string, err error) {
	resp, err := a.oauth.Client(ctx, tok).Get(a.cfg.UserInfoURL)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("userinfo status %d", resp.StatusCode)
	}
	var claims struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&claims); err != nil {
		return "", "", err
	}
	// The identity MUST be the IdP subject ("sub"): it is immutable and unique
	// per IdP. The email is NOT the identity — it may be unverified or later
	// reassigned to a different person, which would let one account take over
	// another. It is used only as a display attribute, and only when verified.
	if claims.Sub == "" {
		return "", "", fmt.Errorf("userinfo response missing required 'sub' claim")
	}
	subject = claims.Sub
	display = claims.Name
	if display == "" {
		if claims.EmailVerified {
			display = claims.Email
		} else {
			display = claims.Sub
		}
	}
	return subject, display, nil
}

// ── helpers ──────────────────────────────────────────────────────────────────

func randomState() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func randomToken() (core.Token, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return core.Token(base64.RawURLEncoding.EncodeToString(b)), nil
}
