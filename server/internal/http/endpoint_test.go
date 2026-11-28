package http_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/koalatea/authserver/server/auth"
	"github.com/koalatea/authserver/server/ent"
	authserverhttp "github.com/koalatea/authserver/server/internal/http"
	"github.com/stretchr/testify/assert"
)

func TestEndpointAccess(t *testing.T) {
	var (
		activated   = &ent.User{Name: "activated", IsActivated: true}
		unactivated = &ent.User{Name: "unactivated", IsActivated: false}
	)
	tests := []struct {
		name     string
		endpoint authserverhttp.Endpoint
		user     *ent.User
		wantCode int
	}{
		{"anonymous on default endpoint", authserverhttp.Endpoint{}, nil, http.StatusUnauthorized},
		{"anonymous on unauthenticated endpoint", authserverhttp.Endpoint{AllowUnauthenticated: true}, nil, http.StatusOK},
		{"unactivated on default endpoint", authserverhttp.Endpoint{}, unactivated, http.StatusForbidden},
		{"unactivated on unauthenticated endpoint", authserverhttp.Endpoint{AllowUnauthenticated: true}, unactivated, http.StatusForbidden},
		{"unactivated on unactivated endpoint", authserverhttp.Endpoint{AllowUnactivated: true}, unactivated, http.StatusOK},
		{"activated on default endpoint", authserverhttp.Endpoint{}, activated, http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.endpoint.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.user != nil {
				req = req.WithContext(auth.NewContext(req.Context(), tc.user))
			}
			w := httptest.NewRecorder()
			tc.endpoint.ServeHTTP(w, req)
			assert.Equal(t, tc.wantCode, w.Code)
		})
	}
}
