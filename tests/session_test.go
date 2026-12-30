package tests

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sangeeth200494/JWT-AUTH_Golang/helpers"
	"github.com/sangeeth200494/JWT-AUTH_Golang/login"
	"github.com/sangeeth200494/JWT-AUTH_Golang/middleware"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
)

func init() {
	if len(os.Getenv("JWT_SECRET")) < 32 {
		os.Setenv("JWT_SECRET", "test-secret-key-1234567890-jwt-secret-testing")
	}
}

func setMockAuthState(t *testing.T, state middleware.AuthState) {
	t.Helper()
	middleware.SetAuthChecker(func(userID uint64, jti string) (middleware.AuthState, error) {
		return state, nil
	})
	t.Cleanup(func() {
		middleware.SetAuthChecker(nil)
	})
}

// TestSessionHandler_Authenticated verifies that an authenticated user receives safe session metadata and a masked token
func TestSessionHandler_Authenticated(t *testing.T) {
	setMockAuthState(t, middleware.AuthState{
		Exists:   true,
		Username: "secure_user",
		Role:     models.RoleSuperAdmin,
		Status:   models.StatusActive,
	})

	now := time.Now()
	// Token claims carry old role "user"; live DB state upgrades/overrides it to "super_admin".
	rawToken, err := helpers.CreateToken(42, "secure_user", now, now, now, models.StatusActive, models.RoleUser)
	if err != nil {
		t.Fatalf("failed to create token: %v", err)
	}

	req := httptest.NewRequest("GET", "/api/v1/auth/session", nil)
	req.AddCookie(&http.Cookie{
		Name:     "jwt_token",
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
	})

	rr := httptest.NewRecorder()
	handler := middleware.AuthMiddleware(http.HandlerFunc(login.SessionHandler))
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected status 200, got: %d, body: %s", rr.Code, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal JSON response: %v", err)
	}

	if auth, ok := resp["authenticated"].(bool); !ok || !auth {
		t.Fatalf("expected authenticated=true, got: %v", resp["authenticated"])
	}
	if tokenType, ok := resp["token_type"].(string); !ok || tokenType != "Bearer JWT" {
		t.Fatalf("expected token_type='Bearer JWT', got: %v", resp["token_type"])
	}
	if sessionStatus, ok := resp["session_status"].(string); !ok || sessionStatus != "active" {
		t.Fatalf("expected session_status='active', got: %v", resp["session_status"])
	}
	if tokenStatus, ok := resp["token_status"].(string); !ok || tokenStatus != "Valid" {
		t.Fatalf("expected token_status='Valid', got: %v", resp["token_status"])
	}

	userMap, _ := resp["user"].(map[string]interface{})
	if userMap["role"] != models.RoleSuperAdmin {
		t.Fatalf("expected live role %q from context, got %v", models.RoleSuperAdmin, userMap["role"])
	}

	maskedToken, ok := resp["masked_token"].(string)
	if !ok || maskedToken == "" || !strings.Contains(maskedToken, "••••••••••••••••") {
		t.Fatalf("expected valid masked_token, got: %q", maskedToken)
	}
	if strings.Contains(rr.Body.String(), rawToken) {
		t.Fatalf("CRITICAL SECURITY VIOLATION: Raw JWT token was leaked in session response!")
	}
}

func TestAuthMiddleware_RejectsDeactivatedDeletedAndRevoked(t *testing.T) {
	now := time.Now()
	rawToken, err := helpers.CreateToken(99, "alice", now, now, now, models.StatusActive, models.RoleUser)
	if err != nil {
		t.Fatalf("failed to create token: %v", err)
	}

	cases := []struct {
		name     string
		state    middleware.AuthState
		wantCode int
	}{
		{"deactivated", middleware.AuthState{Exists: true, Username: "alice", Role: models.RoleUser, Status: models.StatusDeactive}, http.StatusForbidden},
		{"deleted_row_missing", middleware.AuthState{Exists: false}, http.StatusUnauthorized},
		{"soft_deleted", middleware.AuthState{Exists: true, Deleted: true}, http.StatusUnauthorized},
		{"revoked_jti", middleware.AuthState{Revoked: true}, http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setMockAuthState(t, tc.state)
			req := httptest.NewRequest("GET", "/protected", nil)
			req.Header.Set("Authorization", "Bearer "+rawToken)
			rr := httptest.NewRecorder()

			handler := middleware.AuthMiddleware(http.HandlerFunc(login.ProtectedHandler))
			handler.ServeHTTP(rr, req)

			if rr.Code != tc.wantCode {
				t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.wantCode, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestRequireSuperAdmin(t *testing.T) {
	now := time.Now()
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	wrapped := middleware.AuthMiddleware(middleware.RequireSuperAdmin(okHandler))

	for _, tc := range []struct {
		role     string
		wantCode int
	}{
		{models.RoleSuperAdmin, http.StatusOK},
		{models.RoleManager, http.StatusForbidden},
		{models.RoleUser, http.StatusForbidden},
		{"admin", http.StatusForbidden},
	} {
		t.Run("role_"+tc.role, func(t *testing.T) {
			setMockAuthState(t, middleware.AuthState{
				Exists:   true,
				Username: "tester",
				Role:     tc.role,
				Status:   models.StatusActive,
			})
			tok, err := helpers.CreateToken(7, "tester", now, now, now, models.StatusActive, tc.role)
			if err != nil {
				t.Fatalf("failed to create token: %v", err)
			}
			req := httptest.NewRequest("GET", "/admin/users", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rr := httptest.NewRecorder()

			wrapped.ServeHTTP(rr, req)

			if rr.Code != tc.wantCode {
				t.Fatalf("role %q: expected %d, got %d (%s)", tc.role, tc.wantCode, rr.Code, rr.Body.String())
			}
		})
	}
}

// TestSessionHandler_Unauthenticated verifies that unauthenticated requests are rejected
func TestSessionHandler_Unauthenticated(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/v1/auth/session", nil)
	rr := httptest.NewRecorder()

	handler := middleware.AuthMiddleware(http.HandlerFunc(login.SessionHandler))
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got: %d", rr.Code)
	}
}

// TestLogoutHandler verifies that the logout endpoint clears the HttpOnly cookie
func TestLogoutHandler(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/auth/logout", nil)
	rr := httptest.NewRecorder()

	login.LogoutHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected status 200, got: %d", rr.Code)
	}

	cookies := rr.Result().Cookies()
	var jwtCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == "jwt_token" {
			jwtCookie = c
			break
		}
	}

	if jwtCookie == nil {
		t.Fatalf("expected jwt_token cookie to be present in response to clear it")
	}
	if jwtCookie.MaxAge != -1 {
		t.Fatalf("expected cookie MaxAge to be -1, got: %d", jwtCookie.MaxAge)
	}
	if jwtCookie.Value != "" {
		t.Fatalf("expected cookie value to be empty, got: %s", jwtCookie.Value)
	}
}
