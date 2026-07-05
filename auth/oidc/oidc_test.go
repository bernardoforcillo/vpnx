package oidc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"connectrpc.com/connect"

	"github.com/bernardoforcillo/vpnx/auth/oidc"
	"github.com/bernardoforcillo/vpnx/core"
	v1 "github.com/bernardoforcillo/vpnx/gen/vpnx/v1"
	"github.com/bernardoforcillo/vpnx/gen/vpnx/v1/vpnxv1connect"
	"github.com/bernardoforcillo/vpnx/server"
	storememory "github.com/bernardoforcillo/vpnx/store/memory"
)

func key32(seed byte) []byte { return bytes.Repeat([]byte{seed}, 32) }

// mockIdP is an in-process OIDC provider: /authorize auto-approves and redirects
// back with a code; /token returns an access token; /userinfo returns a fixed
// identity. Enough to exercise the OAuth2 code flow without a real IdP.
func mockIdP(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		u, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		rq := u.Query()
		rq.Set("code", "the-code")
		rq.Set("state", q.Get("state"))
		u.RawQuery = rq.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access-token", "token_type": "Bearer", "expires_in": 3600,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub": "alice-sub", "email": "alice@example.com", "email_verified": true, "name": "Alice",
		})
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

// TestOIDCLoginApprovesDevice drives the whole interactive login: a node joins
// (pending, with an AuthURL), a browser completes the IdP login, and the node's
// next poll succeeds with a token — provisioned to the IdP-derived user.
func TestOIDCLoginApprovesDevice(t *testing.T) {
	ctx := context.Background()
	idp := mockIdP(t)

	store := storememory.New()
	if err := store.CreateNetwork(ctx, &core.Network{ID: "net1", Name: "Test"}); err != nil {
		t.Fatalf("seed network: %v", err)
	}

	oa := oidc.New(oidc.Config{
		ClientID:     "client-id",
		ClientSecret: "client-secret",
		AuthURL:      idp.URL + "/authorize",
		TokenURL:     idp.URL + "/token",
		UserInfoURL:  idp.URL + "/userinfo",
		NetworkID:    "net1",
	})

	srv, err := server.New(server.WithDatastore(store), server.WithAuthenticator(oa))
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	coordPath, coordHandler := srv.Handler()
	mux := http.NewServeMux()
	mux.Handle(coordPath, coordHandler)
	mux.Handle("/oidc/", oa.Handler())
	cp := httptest.NewServer(mux)
	t.Cleanup(cp.Close)

	// Now that the control plane's URL is known, finish wiring the authenticator.
	oa.SetBaseURL(cp.URL)
	oa.SetCompleteFunc(srv.CompleteLogin)

	c := vpnxv1connect.NewCoordinationServiceClient(cp.Client(), cp.URL)

	// 1. The node registers (no pre-auth key) → pending, with a login URL.
	reg, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0xA1), NodeKey: key32(0xA2), Hostname: "node-a",
	}))
	if err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}
	if reg.Msg.Status != v1.RegistrationStatus_REGISTRATION_STATUS_NEEDS_APPROVAL {
		t.Fatalf("status = %v, want NEEDS_APPROVAL", reg.Msg.Status)
	}
	if reg.Msg.AuthUrl == "" {
		t.Fatal("expected an auth_url for the interactive login")
	}

	// 2. The user's browser completes the login by following the URL chain
	//    (login → IdP authorize → callback), ending at the success page.
	browser := &http.Client{}
	resp, err := browser.Get(reg.Msg.AuthUrl)
	if err != nil {
		t.Fatalf("browser login: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login flow ended with HTTP %d", resp.StatusCode)
	}

	// 3. The node polls again → now approved, with a session token.
	reg2, err := c.RegisterNode(ctx, connect.NewRequest(&v1.RegisterNodeRequest{
		MachineKey: key32(0xA1), NodeKey: key32(0xA2), Hostname: "node-a",
	}))
	if err != nil {
		t.Fatalf("re-register: %v", err)
	}
	if reg2.Msg.Status != v1.RegistrationStatus_REGISTRATION_STATUS_REGISTERED || reg2.Msg.SessionToken == "" {
		t.Fatalf("after login: status=%v token=%q", reg2.Msg.Status, reg2.Msg.SessionToken)
	}

	// 4. The node was provisioned to the IdP-derived user.
	mk, err := core.NewMachineKey(key32(0xA1))
	if err != nil {
		t.Fatalf("NewMachineKey: %v", err)
	}
	node, err := store.GetNodeByMachineKey(ctx, "net1", mk)
	if err != nil {
		t.Fatalf("GetNodeByMachineKey: %v", err)
	}
	// Identity is the stable IdP subject, NOT the (attacker-reassignable) email.
	if node.UserID != "alice-sub" {
		t.Fatalf("node user = %q, want alice-sub (IdP subject, not email)", node.UserID)
	}
	if !node.Approved {
		t.Fatal("node should be approved after login")
	}
	// The provisioned user carries the verified email as its display name.
	user, err := store.GetUser(ctx, "net1", "alice-sub")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if user.Display != "Alice" {
		t.Fatalf("user display = %q, want Alice", user.Display)
	}

	// 5. Replay protection: re-driving the same completed login is rejected.
	replay, err := browser.Get(reg.Msg.AuthUrl)
	if err != nil {
		t.Fatalf("replay GET: %v", err)
	}
	_ = replay.Body.Close()
	if replay.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed login = HTTP %d, want 400", replay.StatusCode)
	}
}
