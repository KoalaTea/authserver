package oauthclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt"
	"github.com/koalatea/authserver/server/ent"
	"github.com/koalatea/authserver/server/ent/user"
	"golang.org/x/oauth2"
)

const (
	OAuthCookieName   = "oauth-state"
	SessionCookieName = "auth-session"

	// GoogleProfileURL is the endpoint used to obtain profile information for Google logins
	GoogleProfileURL = "https://www.googleapis.com/oauth2/v3/userinfo"
)

var (
	ErrOAuthNoStatePresented          = fmt.Errorf("no OAuth state presented")
	ErrOAuthNoCookieFound             = fmt.Errorf("no OAuth cookie found")
	ErrOAuthInvalidCookie             = fmt.Errorf("invalid OAuth cookie provided")
	ErrOAuthInvalidState              = fmt.Errorf("presented OAuth state is invalid")
	ErrOAuthExchangeFailed            = fmt.Errorf("failed to exchange authorization code for an access token from identity provider")
	ErrOAuthFailedToObtainProfileInfo = fmt.Errorf("failed to obtain profile information from identity provider")
	ErrOAuthFailedToParseProfileInfo  = fmt.Errorf("failed to parse profile information returned by identity provider")
	ErrOAuthInvalidProfileInfo        = fmt.Errorf("failed to parse profile information returned by identity provider")
	ErrOAuthFailedUserLookup          = fmt.Errorf("failed to lookup user account")
)

// NewOAuthLoginHandler returns an http endpoint that redirects the user to the configured OAuth consent flow
// It will set a JWT in a cookie that will later be used to verify the OAuth state
func NewOAuthLoginHandler(cfg oauth2.Config, privKey ed25519.PrivateKey) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Create a new random string to prevent against CSRF attacks
		state := newOAuthState()

		// Generate OAuth URL based on this state
		url := cfg.AuthCodeURL(state)

		// Set a JWT to verify the state after consent flow redirect
		http.SetCookie(w, newOAuthStateCookie(privKey, state))

		// Redirect to identity provider
		http.Redirect(w, req, url, http.StatusFound)

		slog.InfoContext(req.Context(), "starting oauth flow for new login")
	})
}

// NewGoogleCallbackHandler returns an http endpoint that validates the request was
// redirected from Google after a consent flow and initializes a user session
func NewGoogleCallbackHandler(cfg oauth2.Config, pubKey ed25519.PublicKey, graph *ent.Client, profileURL string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if err := verifyOAuthState(req, pubKey); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Exchange the authorization code for an access token from the IDP
		accessToken, err := cfg.Exchange(req.Context(), req.FormValue("code"))
		if err != nil {
			slog.ErrorContext(req.Context(), "failed to exchange auth code for an access token", "err", err)
			http.Error(w, ErrOAuthExchangeFailed.Error(), http.StatusInternalServerError)
			return
		}

		// Obtain profile information from identity provider
		client := cfg.Client(req.Context(), accessToken)
		resp, err := client.Get(profileURL)
		if err != nil {
			slog.ErrorContext(req.Context(), "failed to obtain profile info", "err", err)
			http.Error(w, ErrOAuthFailedToObtainProfileInfo.Error(), http.StatusInternalServerError)
			return
		}
		defer resp.Body.Close()

		// Parse Profile Info
		var profile struct {
			OAuthID string `json:"sub"`
			Email   string `json:"email"`
			Name    string `json:"name"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&profile); err != nil {
			slog.ErrorContext(req.Context(), "failed to parse profile info", "err", err)
			http.Error(w, ErrOAuthFailedToParseProfileInfo.Error(), http.StatusInternalServerError)
			return
		}
		if profile.OAuthID == "" {
			slog.ErrorContext(req.Context(), "profile info was missing OAuthID")
			http.Error(w, ErrOAuthInvalidProfileInfo.Error(), http.StatusInternalServerError)
			return
		}

		LoginUser(w, req, graph, profile.OAuthID, DisplayName(profile.Name, profile.Email))
	})
}

// LoginUser looks up the user with the given OAuth identity, creating an unactivated user if one does not exist,
// then sets the session cookie and redirects to the UI
func LoginUser(w http.ResponseWriter, req *http.Request, graph *ent.Client, identity string, name string) {
	ctx := req.Context()
	usr, err := graph.User.Query().
		Where(user.OAuthID(identity)).
		Only(ctx)
	if ent.IsNotFound(err) {
		// If the user is not yet registered, create the user
		usr, err = graph.User.Create().
			SetName(name).
			SetOAuthID(identity).
			Save(ctx)
		if err != nil {
			slog.ErrorContext(ctx, "failed to register user", "err", err)
			http.Error(w, ErrOAuthFailedUserLookup.Error(), http.StatusInternalServerError)
			return
		}
		slog.InfoContext(ctx, "registered new user", "user_name", usr.Name, "user_id", usr.ID)
	} else if err != nil {
		slog.ErrorContext(ctx, "failed to lookup user profile", "err", err)
		http.Error(w, ErrOAuthFailedUserLookup.Error(), http.StatusInternalServerError)
		return
	} else {
		slog.InfoContext(ctx, "new login for user", "user_name", usr.Name, "user_id", usr.ID)
	}

	SetSessionCookie(w, usr.SessionToken)
	http.Redirect(w, req, "/", http.StatusFound)
}

// SetSessionCookie sets the cookie used to authenticate the user's session
func SetSessionCookie(w http.ResponseWriter, sessionToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sessionToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().AddDate(0, 1, 0),
	})
}

// DisplayName returns the first non-empty candidate, trimmed to fit the user name length limits (3-25 characters)
func DisplayName(candidates ...string) string {
	for _, name := range candidates {
		if utf8.RuneCountInString(name) > 25 {
			name = string([]rune(name)[:25])
		}
		if utf8.RuneCountInString(name) >= 3 {
			return name
		}
	}
	return "user"
}

// verifyOAuthState ensures the state presented in the redirect matches the state stored in the signed OAuth cookie
func verifyOAuthState(req *http.Request, pubKey ed25519.PublicKey) error {
	presentedState := req.FormValue("state")
	if presentedState == "" {
		return ErrOAuthNoStatePresented
	}

	oauthCookie, err := req.Cookie(OAuthCookieName)
	if err != nil {
		return ErrOAuthNoCookieFound
	}

	// Verify JWT in provided OAuth cookie
	var claims jwt.StandardClaims
	stateToken, err := jwt.ParseWithClaims(oauthCookie.Value, &claims, func(stateToken *jwt.Token) (interface{}, error) {
		// Ensure ed25519 was used
		if _, ok := stateToken.Method.(*jwt.SigningMethodEd25519); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", stateToken.Header["alg"])
		}
		return pubKey, nil
	})
	if err != nil || !stateToken.Valid {
		return ErrOAuthInvalidCookie
	}

	// Ensure presented OAuth state matches expected (stored in JWT)
	if presentedState != claims.Id {
		return ErrOAuthInvalidState
	}
	return nil
}

func newOAuthStateCookie(privKey ed25519.PrivateKey, state string) *http.Cookie {
	expiresAt := time.Now().Add(10 * time.Minute)
	claims := jwt.StandardClaims{
		Id:        state,
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: expiresAt.Unix(),
	}
	token := jwt.NewWithClaims(&jwt.SigningMethodEd25519{}, claims)
	tokenStr, err := token.SignedString(privKey)
	if err != nil {
		panic(fmt.Errorf("failed to create oauth-state JWT: %w", err))
	}

	return &http.Cookie{
		Name:     OAuthCookieName,
		Value:    tokenStr,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
	}
}

func newOAuthState() string {
	buf := make([]byte, 32)
	_, err := io.ReadFull(rand.Reader, buf)
	if err != nil {
		panic(fmt.Errorf("failed to generate oauth state: %w", err))
	}
	return base64.StdEncoding.EncodeToString(buf)
}
