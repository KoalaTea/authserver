package oauthclient_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/koalatea/authserver/server/ent"
	"github.com/koalatea/authserver/server/ent/enttest"
	"github.com/koalatea/authserver/server/oauthclient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	_ "github.com/koalatea/authserver/server/ent/runtime"
	_ "github.com/mattn/go-sqlite3"
)

const (
	testClientID = "test-client"
	testCode     = "good-code"
)

// newFakeProvider serves the token and profile endpoints of an OAuth identity provider
func newFakeProvider(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code") != testCode {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]any{
			"access_token": "test-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-access-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		writeJSON(w, map[string]any{"sub": "google-sub", "name": "Google Person"})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func newGraph(t *testing.T) *ent.Client {
	t.Helper()
	graph := enttest.Open(t, "sqlite3", fmt.Sprintf("file:%s?mode=memory&cache=shared&_fk=1", t.Name()))
	t.Cleanup(func() { graph.Close() })
	return graph
}

// startLogin runs the login handler and returns the state sent to the identity provider and the state cookie
func startLogin(t *testing.T, loginHandler http.Handler, providerURL string) (string, *http.Cookie) {
	t.Helper()
	w := httptest.NewRecorder()
	loginHandler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oauth/login", nil))
	require.Equal(t, http.StatusFound, w.Code)

	location, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, providerURL+"/authorize", location.Scheme+"://"+location.Host+location.Path)
	assert.Equal(t, testClientID, location.Query().Get("client_id"))
	state := location.Query().Get("state")
	require.NotEmpty(t, state)

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	require.Equal(t, oauthclient.OAuthCookieName, cookies[0].Name)
	return state, cookies[0]
}

// callback runs the callback handler as if redirected back from the identity provider
func callback(callbackHandler http.Handler, state string, code string, stateCookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+url.Values{"state": {state}, "code": {code}}.Encode(), nil)
	if stateCookie != nil {
		req.AddCookie(stateCookie)
	}
	w := httptest.NewRecorder()
	callbackHandler.ServeHTTP(w, req)
	return w
}

func requireSessionFor(t *testing.T, w *httptest.ResponseRecorder, usr *ent.User) {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	assert.Equal(t, "/", w.Header().Get("Location"))
	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(t, oauthclient.SessionCookieName, cookies[0].Name)
	assert.Equal(t, usr.SessionToken, cookies[0].Value)
}

func TestGoogleLogin(t *testing.T) {
	ctx := context.Background()
	provider := newFakeProvider(t)
	graph := newGraph(t)
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	cfg := oauth2.Config{
		ClientID:     testClientID,
		ClientSecret: "secret",
		RedirectURL:  "http://localhost:8080/oauth/authorize",
		Endpoint:     oauth2.Endpoint{AuthURL: provider.URL + "/authorize", TokenURL: provider.URL + "/token"},
	}
	loginHandler := oauthclient.NewOAuthLoginHandler(cfg, privKey)
	callbackHandler := oauthclient.NewGoogleCallbackHandler(cfg, pubKey, graph, provider.URL+"/userinfo")

	t.Run("new user is registered unactivated", func(t *testing.T) {
		state, cookie := startLogin(t, loginHandler, provider.URL)
		w := callback(callbackHandler, state, testCode, cookie)

		usr := graph.User.Query().OnlyX(ctx)
		assert.Equal(t, "google-sub", usr.OAuthID)
		assert.Equal(t, "Google Person", usr.Name)
		assert.False(t, usr.IsActivated)
		requireSessionFor(t, w, usr)
	})

	t.Run("existing user logs in", func(t *testing.T) {
		state, cookie := startLogin(t, loginHandler, provider.URL)
		w := callback(callbackHandler, state, testCode, cookie)
		assert.Equal(t, 1, graph.User.Query().CountX(ctx))
		requireSessionFor(t, w, graph.User.Query().OnlyX(ctx))
	})

	t.Run("mismatched state", func(t *testing.T) {
		_, cookie := startLogin(t, loginHandler, provider.URL)
		w := callback(callbackHandler, "wrong-state", testCode, cookie)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Empty(t, w.Result().Cookies())
	})

	t.Run("missing state cookie", func(t *testing.T) {
		state, _ := startLogin(t, loginHandler, provider.URL)
		w := callback(callbackHandler, state, testCode, nil)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("bad code", func(t *testing.T) {
		state, cookie := startLogin(t, loginHandler, provider.URL)
		w := callback(callbackHandler, state, "bad-code", cookie)
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.Empty(t, w.Result().Cookies())
	})
}

func TestDisplayName(t *testing.T) {
	assert.Equal(t, "Alice", oauthclient.DisplayName("", "Alice"))
	assert.Equal(t, "bob@example.com", oauthclient.DisplayName("ab", "bob@example.com"))
	assert.Equal(t, "abcdefghijklmnopqrstuvwxy", oauthclient.DisplayName("abcdefghijklmnopqrstuvwxyz"))
	assert.Equal(t, "user", oauthclient.DisplayName("", "x"))
}
