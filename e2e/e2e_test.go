//go:build e2e

// Run through `npm run e2e`: run.mjs starts wrangler dev, seeds D1 and sets the E2E_* variables.
package e2e

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"tessera-e2e/pocketid"
)

func env(t *testing.T, k string) string {
	t.Helper()
	v := os.Getenv(k)
	if v == "" {
		t.Fatalf("%s not set (run via npm run e2e)", k)
	}
	return v
}

func TestOIDCFlow(t *testing.T) {
	base := env(t, "TESSERA_URL")
	ctx := context.Background()
	prov, err := oidc.NewProvider(ctx, base)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	cfg := oauth2.Config{
		ClientID: env(t, "E2E_CLIENT_ID"), ClientSecret: env(t, "E2E_CLIENT_SECRET"),
		RedirectURL: "http://localhost:8080/auth/callback", Endpoint: prov.Endpoint(),
		Scopes: []string{oidc.ScopeOpenID, "email", "profile", "groups"},
	}
	state, nonce, verifier := rnd(), rnd(), oauth2.GenerateVerifier()
	authURL := cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))

	// Browser stand-in: a session cookie seeded in D1, redirects not followed.
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest(http.MethodGet, authURL, nil)
	req.Header.Set("Cookie", "__Host-tessera_session="+env(t, "E2E_SESSION"))
	res, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc, err := res.Location()
	if err != nil || res.StatusCode/100 != 3 {
		t.Fatalf("authorize: status %d, location err %v", res.StatusCode, err)
	}
	if loc.Query().Get("state") != state {
		t.Fatalf("state mismatch in %s", loc)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %s", loc)
	}

	tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := prov.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		t.Fatalf("verify id_token: %v", err)
	}
	if idt.Nonce != nonce {
		t.Fatalf("nonce %q, want %q", idt.Nonce, nonce)
	}
	var claims struct {
		Email, Name string
		Groups      []string
	}
	if err := idt.Claims(&claims); err != nil {
		t.Fatal(err)
	}
	if claims.Email != "alice@example.test" || claims.Name != "Alice Example" || !slices.Equal(claims.Groups, []string{"labextend"}) {
		t.Fatalf("claims = %+v", claims)
	}

	// The same code must not work twice.
	if _, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier)); err == nil {
		t.Fatal("auth code was accepted twice")
	}
}

func TestAdminAPI(t *testing.T) {
	base := env(t, "TESSERA_URL")
	ctx := context.Background()
	c := pocketid.New(base, env(t, "E2E_API_KEY"))

	users, err := c.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(users, func(u pocketid.PUser) bool { return u.Username == "alice" }) {
		t.Fatalf("alice missing in %+v", users)
	}
	u, err := c.CreateUser(ctx, "newbie", "newbie@example.test", "New", "Bie")
	if err != nil || u.ID == "" {
		t.Fatalf("create user: %+v %v", u, err)
	}

	if err := c.AddToGroup(ctx, "filer2", u.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(groupMembers(t, base), u.ID) {
		t.Fatal("user not in group after AddToGroup")
	}
	if err := c.RemoveFromGroup(ctx, "filer2", u.ID); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(groupMembers(t, base), u.ID) {
		t.Fatal("user still in group after RemoveFromGroup")
	}

	link, err := c.OneTimeAccessURL(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, base+"/lc/") {
		t.Fatalf("link = %s", link)
	}
	res, err := http.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(b), "Continue") {
		t.Fatalf("login link page: %d", res.StatusCode)
	}
}

// groupMembers reads the filer2 group through the raw API (the client's reader is unexported).
func groupMembers(t *testing.T, base string) []string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+"/api/user-groups/"+env(t, "E2E_FILER2_GROUP_ID"), nil)
	req.Header.Set("X-API-KEY", env(t, "E2E_API_KEY"))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var g struct{ Users []struct{ ID string } }
	if err := json.NewDecoder(res.Body).Decode(&g); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, u := range g.Users {
		ids = append(ids, u.ID)
	}
	return ids
}

func rnd() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
