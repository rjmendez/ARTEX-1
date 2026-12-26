package server

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Autumn-27/artex/db"
)

var ssoNow = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

// newTestVerifier returns an AccessSSO with one RSA key injected (no network),
// the private key to sign with, and that key's kid.
func newTestVerifier(t *testing.T) (*AccessSSO, *rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAccessSSO("team.cloudflareaccess.com", "test-aud", "cf-access")
	if err != nil || a == nil {
		t.Fatalf("NewAccessSSO: a=%v err=%v", a, err)
	}
	a.now = func() time.Time { return ssoNow }
	const kid = "kid-1"
	a.mu.Lock()
	a.keys = map[string]*rsa.PublicKey{kid: &priv.PublicKey}
	a.fetchedAt = ssoNow
	a.mu.Unlock()
	return a, priv, kid
}

func signAccess(t *testing.T, priv *rsa.PrivateKey, kid string, method jwt.SigningMethod, key any, c accessTokenClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, c)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// goodClaims is a valid token body for verifier a.
func goodClaims(a *AccessSSO) accessTokenClaims {
	return accessTokenClaims{
		Email: "josh@maladjustedsecurity.com",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    a.issuer,
			Audience:  jwt.ClaimStrings{a.aud},
			Subject:   "sub-123",
			ExpiresAt: jwt.NewNumericDate(ssoNow.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(ssoNow),
		},
	}
}

func TestRSAPublicKeyFromJWK(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
	pub, err := rsaPublicKeyFromJWK(n, e)
	if err != nil {
		t.Fatalf("rsaPublicKeyFromJWK: %v", err)
	}
	if pub.N.Cmp(priv.N) != 0 || pub.E != priv.E {
		t.Fatalf("round-trip mismatch: N equal=%v E got=%d want=%d", pub.N.Cmp(priv.N) == 0, pub.E, priv.E)
	}
	if _, err := rsaPublicKeyFromJWK("!!!not-base64!!!", e); err == nil {
		t.Fatal("bad modulus base64 should error")
	}
}

func TestAccessSSOVerify(t *testing.T) {
	a, priv, kid := newTestVerifier(t)

	// Positive: a well-formed token verifies to its subject and email.
	id, err := a.verify(signAccess(t, priv, kid, jwt.SigningMethodRS256, priv, goodClaims(a)))
	if err != nil {
		t.Fatalf("valid token: unexpected error %v", err)
	}
	if id.Subject != "sub-123" || id.Email != "josh@maladjustedsecurity.com" {
		t.Fatalf("valid token identity = %+v, want sub-123 / josh@maladjustedsecurity.com", id)
	}

	// Negative twins — each a single deviation from goodClaims.
	wrongAud := goodClaims(a)
	wrongAud.Audience = jwt.ClaimStrings{"some-other-app"}

	wrongIss := goodClaims(a)
	wrongIss.Issuer = "https://evil.cloudflareaccess.com"

	expired := goodClaims(a)
	expired.ExpiresAt = jwt.NewNumericDate(ssoNow.Add(-time.Hour))

	noExp := goodClaims(a)
	noExp.ExpiresAt = nil

	noSub := goodClaims(a)
	noSub.Subject = ""

	otherPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		token string
		want  error
	}{
		{"empty", "", errAccessNoAssertion},
		{"wrong aud", signAccess(t, priv, kid, jwt.SigningMethodRS256, priv, wrongAud), errAccessInvalid},
		{"wrong issuer", signAccess(t, priv, kid, jwt.SigningMethodRS256, priv, wrongIss), errAccessInvalid},
		{"expired", signAccess(t, priv, kid, jwt.SigningMethodRS256, priv, expired), errAccessInvalid},
		{"no exp", signAccess(t, priv, kid, jwt.SigningMethodRS256, priv, noExp), errAccessInvalid},
		{"no subject", signAccess(t, priv, kid, jwt.SigningMethodRS256, priv, noSub), errAccessInvalid},
		{"wrong signing key", signAccess(t, otherPriv, kid, jwt.SigningMethodRS256, otherPriv, goodClaims(a)), errAccessInvalid},
		{"unknown kid", signAccess(t, priv, "kid-unknown", jwt.SigningMethodRS256, priv, goodClaims(a)), errAccessInvalid},
		{"hs256 downgrade", signAccess(t, priv, kid, jwt.SigningMethodHS256, []byte("secret-key"), goodClaims(a)), errAccessInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// "unknown kid" would hit the network on a real verifier; the
			// injected key is fresh so keyByID returns the miss without fetching.
			got, err := a.verify(c.token)
			if !errors.Is(err, c.want) {
				t.Fatalf("verify err = %v, want %v (identity %+v)", err, c.want, got)
			}
		})
	}
}

func TestSSOUsername(t *testing.T) {
	if got := ssoUsername("josh@maladjustedsecurity.com", "sub-123"); got != "josh@maladjustedsecurity.com" {
		t.Fatalf("usable email: got %q, want the email", got)
	}
	if got := ssoUsername("", "sub-123"); got != "sub-123" {
		t.Fatalf("empty email: got %q, want the subject", got)
	}
	if got := ssoUsername("has space\x00control", "sub-123"); got != "sub-123" {
		t.Fatalf("unusable email: got %q, want the subject fallback", got)
	}
}

// fakeSSOUsers is an in-memory ssoUserStore.
type fakeSSOUsers struct {
	byID      map[string]int64 // provider|subject -> user id
	users     map[int64]*db.User
	nextID    int64
	creates   int
	createErr error
}

func newFakeSSOUsers() *fakeSSOUsers {
	return &fakeSSOUsers{byID: map[string]int64{}, users: map[int64]*db.User{}, nextID: 1}
}

func (f *fakeSSOUsers) key(p, s string) string { return p + "|" + s }

func (f *fakeSSOUsers) GetUserByIdentity(providerID, subject string) (*db.User, error) {
	if id, ok := f.byID[f.key(providerID, subject)]; ok {
		u := *f.users[id]
		return &u, nil
	}
	return nil, nil
}

func (f *fakeSSOUsers) CreateUser(n db.NewUser) (*db.User, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	for _, u := range f.users {
		if strings.EqualFold(u.Username, n.Username) {
			return nil, db.ErrUsernameTaken
		}
	}
	f.creates++
	u := &db.User{ID: f.nextID, Username: n.Username, DisplayName: n.DisplayName, Email: n.Email, Source: n.Source}
	f.users[u.ID] = u
	f.nextID++
	return u, nil
}

func (f *fakeSSOUsers) LinkIdentity(userID int64, providerID, subject string) error {
	k := f.key(providerID, subject)
	if _, ok := f.byID[k]; ok {
		return db.ErrIdentityLinked
	}
	f.byID[k] = userID
	return nil
}

// ssoHandlerServer builds a Server whose SSO handler can run without a database.
func ssoHandlerServer(t *testing.T, a *AccessSSO, users *fakeSSOUsers) *Server {
	t.Helper()
	return &Server{
		jwtKey:    []byte("0123456789abcdef0123456789abcdef"),
		sessions:  newMemSessions(),
		ssoUsers:  users,
		accessSSO: a,
	}
}

func postSSO(t *testing.T, s *Server, assertion string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/auth/sso", nil)
	if assertion != "" {
		r.Header.Set("Cf-Access-Jwt-Assertion", assertion)
	}
	w := httptest.NewRecorder()
	s.authSSO(w, r)
	return w
}

func TestAuthSSOHandler(t *testing.T) {
	a, priv, kid := newTestVerifier(t)
	good := signAccess(t, priv, kid, jwt.SigningMethodRS256, priv, goodClaims(a))

	// Valid assertion → 200 with a token, user provisioned and linked once.
	users := newFakeSSOUsers()
	s := ssoHandlerServer(t, a, users)
	w := postSSO(t, s, good)
	if w.Code != 200 {
		t.Fatalf("valid: status=%d body=%s", w.Code, w.Body.String())
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Token == "" {
		t.Fatalf("valid: token missing: body=%s err=%v", w.Body.String(), err)
	}
	if users.creates != 1 {
		t.Fatalf("valid: creates=%d, want 1", users.creates)
	}

	// Same identity again → reuse, no second user.
	if w := postSSO(t, s, good); w.Code != 200 {
		t.Fatalf("reuse: status=%d body=%s", w.Code, w.Body.String())
	}
	if users.creates != 1 {
		t.Fatalf("reuse: creates=%d, want 1 (identity reused)", users.creates)
	}

	// Invalid assertion → 401, no user created.
	badAud := goodClaims(a)
	badAud.Audience = jwt.ClaimStrings{"other"}
	users2 := newFakeSSOUsers()
	s2 := ssoHandlerServer(t, a, users2)
	if w := postSSO(t, s2, signAccess(t, priv, kid, jwt.SigningMethodRS256, priv, badAud)); w.Code != 401 {
		t.Fatalf("invalid: status=%d body=%s", w.Code, w.Body.String())
	}
	if users2.creates != 0 {
		t.Fatalf("invalid: creates=%d, want 0", users2.creates)
	}

	// No assertion → 401.
	if w := postSSO(t, s2, ""); w.Code != 401 {
		t.Fatalf("no assertion: status=%d", w.Code)
	}

	// SSO not configured → 404.
	if w := postSSO(t, ssoHandlerServer(t, nil, newFakeSSOUsers()), good); w.Code != 404 {
		t.Fatalf("unconfigured: status=%d", w.Code)
	}

	// Disabled linked user → 403.
	users3 := newFakeSSOUsers()
	disabled := &db.User{ID: 9, Username: "josh@maladjustedsecurity.com", Source: db.UserSourceOIDC}
	now := ssoNow
	disabled.DisabledAt = &now
	users3.users[9] = disabled
	users3.byID[users3.key("cf-access", "sub-123")] = 9
	if w := postSSO(t, ssoHandlerServer(t, a, users3), good); w.Code != 403 {
		t.Fatalf("disabled: status=%d body=%s", w.Code, w.Body.String())
	}
}
