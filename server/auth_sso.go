package server

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Autumn-27/artex/db"
)

// AccessSSO verifies Cloudflare Access application tokens and is the basis of
// POST /api/auth/sso. Cloudflare Access authenticates the person at the edge
// against the application's policy, then adds a signed JWT
// (Cf-Access-Jwt-Assertion) to every request it proxies to this origin. ARTEX
// does not trust that header blindly: it verifies the signature against the
// team's published keys, the issuer and the application AUD before it looks up
// or provisions the user. The allowlist of who may reach the panel lives in
// the Cloudflare Access policy, not here.
type AccessSSO struct {
	issuer     string // https://<team>.cloudflareaccess.com
	aud        string // the Access application AUD tag
	providerID string // user_identities.provider_id for these accounts
	certsURL   string // JWKS endpoint; a field so tests can point it elsewhere
	httpc      *http.Client
	now        func() time.Time

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

const (
	accessProviderDefault = "cf-access"
	accessKeyTTL          = time.Hour
)

var (
	// errAccessNoAssertion: the request carried no Access assertion at all.
	errAccessNoAssertion = errors.New("no Cloudflare Access assertion")
	// errAccessInvalid: an assertion was present but did not verify.
	errAccessInvalid = errors.New("Cloudflare Access assertion is invalid")
)

// NewAccessSSO builds the verifier from configuration, or returns nil, nil when
// SSO is not configured (teamDomain or aud empty). teamDomain is the Access
// team domain, <team>.cloudflareaccess.com, with or without the https:// prefix;
// aud is the Access application's AUD tag. provider names the identity provider
// recorded on user_identities rows and defaults to "cf-access".
func NewAccessSSO(teamDomain, aud, provider string) (*AccessSSO, error) {
	teamDomain = strings.TrimSpace(teamDomain)
	teamDomain = strings.TrimPrefix(teamDomain, "https://")
	teamDomain = strings.TrimPrefix(teamDomain, "http://")
	teamDomain = strings.TrimSuffix(teamDomain, "/")
	aud = strings.TrimSpace(aud)
	if teamDomain == "" || aud == "" {
		return nil, nil
	}
	if strings.ContainsAny(teamDomain, "/ \t") {
		return nil, fmt.Errorf("ARTEX_ACCESS_TEAM_DOMAIN %q must be a bare host like team.cloudflareaccess.com", teamDomain)
	}
	provider = strings.TrimSpace(provider)
	if provider == "" {
		provider = accessProviderDefault
	}
	issuer := "https://" + teamDomain
	return &AccessSSO{
		issuer:     issuer,
		aud:        aud,
		providerID: provider,
		certsURL:   issuer + "/cdn-cgi/access/certs",
		httpc:      &http.Client{Timeout: 10 * time.Second},
		now:        time.Now,
		keys:       map[string]*rsa.PublicKey{},
	}, nil
}

// Issuer is the expected token issuer, for startup logging.
func (a *AccessSSO) Issuer() string { return a.issuer }

// accessIdentity is the subject and email a verified Access token names.
type accessIdentity struct {
	Subject string
	Email   string
}

// accessTokenClaims adds Cloudflare's email claim to the registered claims.
type accessTokenClaims struct {
	Email string `json:"email"`
	jwt.RegisteredClaims
}

// verify checks raw against the team keys, the issuer and the application AUD,
// and returns the identity it names. The signature must be RS256, the token
// must carry exp, and iss and aud must match exactly. Any failure is
// errAccessInvalid; an empty assertion is errAccessNoAssertion.
func (a *AccessSSO) verify(raw string) (accessIdentity, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return accessIdentity{}, errAccessNoAssertion
	}
	claims := &accessTokenClaims{}
	keyfunc := func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return a.keyByID(kid)
	}
	t, err := jwt.ParseWithClaims(raw, claims, keyfunc,
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(a.issuer),
		jwt.WithAudience(a.aud),
		jwt.WithTimeFunc(a.now),
	)
	if err != nil || !t.Valid || claims.Subject == "" {
		return accessIdentity{}, errAccessInvalid
	}
	return accessIdentity{Subject: claims.Subject, Email: strings.TrimSpace(claims.Email)}, nil
}

// keyByID returns the RSA public key for kid, refreshing the JWKS cache when
// the key is unknown or the cache is older than accessKeyTTL. On a refresh
// failure a still-cached key is used, so a brief JWKS outage does not reject
// everyone.
func (a *AccessSSO) keyByID(kid string) (*rsa.PublicKey, error) {
	if kid == "" {
		return nil, errors.New("Access token has no kid")
	}
	a.mu.Lock()
	k, ok := a.keys[kid]
	fresh := !a.fetchedAt.IsZero() && a.now().Sub(a.fetchedAt) < accessKeyTTL
	a.mu.Unlock()
	if ok && fresh {
		return k, nil
	}
	if err := a.refreshKeys(); err != nil {
		if ok {
			return k, nil
		}
		return nil, err
	}
	a.mu.Lock()
	k, ok = a.keys[kid]
	a.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no Access signing key for kid %q", kid)
	}
	return k, nil
}

// refreshKeys fetches and parses the team JWKS, replacing the cache only on a
// fully successful fetch with at least one usable RSA key.
func (a *AccessSSO) refreshKeys() error {
	req, err := http.NewRequest(http.MethodGet, a.certsURL, nil)
	if err != nil {
		return err
	}
	resp, err := a.httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Access JWKS fetch: HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}
	m := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		pk, err := rsaPublicKeyFromJWK(k.N, k.E)
		if err != nil {
			continue
		}
		m[k.Kid] = pk
	}
	if len(m) == 0 {
		return errors.New("Access JWKS had no usable RSA keys")
	}
	a.mu.Lock()
	a.keys = m
	a.fetchedAt = a.now()
	a.mu.Unlock()
	return nil
}

// rsaPublicKeyFromJWK builds an RSA public key from the base64url modulus and
// exponent of a JWK. The exponent must be a sane positive value.
func rsaPublicKeyFromJWK(nB64, eB64 string) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(nB64, "="))
	if err != nil {
		return nil, fmt.Errorf("modulus: %w", err)
	}
	eb, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(eB64, "="))
	if err != nil {
		return nil, fmt.Errorf("exponent: %w", err)
	}
	if len(nb) == 0 || len(eb) == 0 {
		return nil, errors.New("empty modulus or exponent")
	}
	e := new(big.Int).SetBytes(eb)
	if !e.IsInt64() || e.Int64() < 2 || e.Int64() > 1<<31-1 {
		return nil, fmt.Errorf("implausible RSA exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(e.Int64())}, nil
}

// ssoUserStore is the slice of the user store the SSO exchange needs. *db.DB
// satisfies it; a test injects a fake.
type ssoUserStore interface {
	GetUserByIdentity(providerID, subject string) (*db.User, error)
	CreateUser(db.NewUser) (*db.User, error)
	LinkIdentity(userID int64, providerID, subject string) error
}

func (s *Server) ssoUserStore() ssoUserStore {
	if s.ssoUsers != nil {
		return s.ssoUsers
	}
	return s.m.pg
}

// ssoUsername derives a username from the identity: the email when it is a
// usable username, otherwise the opaque subject (always present).
func ssoUsername(email, subject string) string {
	email = strings.TrimSpace(email)
	if email != "" && possibleUsername(email) {
		return email
	}
	return subject
}

// ssoUser finds the user linked to the Access identity, or provisions a new
// SSO user and links it. A disabled user is refused with errAccountDisabled.
// A concurrent provision that wins the identity link is resolved by reading
// the winner back.
func (s *Server) ssoUser(id accessIdentity) (*db.User, error) {
	store := s.ssoUserStore()
	u, err := store.GetUserByIdentity(s.accessSSO.providerID, id.Subject)
	if err != nil {
		return nil, err
	}
	if u != nil {
		if u.DisabledAt != nil {
			return nil, errAccountDisabled
		}
		return u, nil
	}
	var email *string
	if id.Email != "" {
		e := id.Email
		email = &e
	}
	name := ssoUsername(id.Email, id.Subject)
	cu, err := store.CreateUser(db.NewUser{Username: name, DisplayName: id.Email, Email: email, Source: db.UserSourceOIDC})
	if errors.Is(err, db.ErrUsernameTaken) {
		// A different person already holds this username (e.g. the same local
		// part from another provider). Fall back to the opaque subject, which
		// is unique per identity.
		cu, err = store.CreateUser(db.NewUser{Username: id.Subject, DisplayName: id.Email, Email: email, Source: db.UserSourceOIDC})
	}
	if err != nil {
		return nil, err
	}
	if err := store.LinkIdentity(cu.ID, s.accessSSO.providerID, id.Subject); err != nil {
		if errors.Is(err, db.ErrIdentityLinked) {
			if again, gerr := store.GetUserByIdentity(s.accessSSO.providerID, id.Subject); gerr == nil && again != nil {
				if again.DisabledAt != nil {
					return nil, errAccountDisabled
				}
				return again, nil
			}
		}
		return nil, err
	}
	return cu, nil
}

// authSSO exchanges a Cloudflare Access assertion for an ARTEX session token,
// the same shape POST /api/auth/login returns. It is public (requireAuth
// exempts /api/auth/), because it establishes the session. 404 when SSO is not
// configured, 401 without a valid assertion, 403 for a disabled account.
func (s *Server) authSSO(w http.ResponseWriter, r *http.Request) {
	if s.accessSSO == nil {
		writeErr(w, http.StatusNotFound, "Single sign-on is not configured")
		return
	}
	raw := r.Header.Get("Cf-Access-Jwt-Assertion")
	if raw == "" {
		if c, err := r.Cookie("CF_Authorization"); err == nil {
			raw = c.Value
		}
	}
	id, err := s.accessSSO.verify(raw)
	if err != nil {
		if errors.Is(err, errAccessNoAssertion) {
			writeErr(w, http.StatusUnauthorized, "No Cloudflare Access session")
			return
		}
		writeErr(w, http.StatusUnauthorized, "Cloudflare Access session is invalid")
		return
	}
	if s.pwdState.Load() == pwdUnreadable {
		s.loadPasswordVersion()
	}
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return
	}
	version := s.pwdVersion.Load()
	u, err := s.ssoUser(id)
	if err != nil {
		if errors.Is(err, errAccountDisabled) {
			writeErr(w, http.StatusForbidden, "Account is disabled")
			return
		}
		logSessionStoreError("resolving the SSO user", err)
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return
	}
	tok, err := s.issueSession(r, u, version)
	if err != nil {
		issueSessionFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok})
}

// WithAccessSSO sets the Cloudflare Access SSO verifier; a nil verifier leaves
// SSO disabled.
func WithAccessSSO(a *AccessSSO) Option {
	return func(s *Server) { s.accessSSO = a }
}
