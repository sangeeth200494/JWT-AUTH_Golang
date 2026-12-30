package login

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sangeeth200494/JWT-AUTH_Golang/database"
	"github.com/sangeeth200494/JWT-AUTH_Golang/helpers"
	"github.com/sangeeth200494/JWT-AUTH_Golang/middleware"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
	"gorm.io/gorm"
)

// Home is a public health / welcome endpoint
func Home(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(&models.APIResponse{
		Code:    http.StatusOK,
		Message: "Welcome Home..!",
		Details: "You Are Entered Into A Server",
	})
}

const maxFailedLogins = 5

// dummyHash lets unknown-email logins take the same time as wrong-password
// logins, so attackers cannot tell which emails are registered by timing.
const dummyHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// LoginHandler authenticates the user, sets a secure HttpOnly cookie, and returns safe user session data
func LoginHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req loginRequest
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "invalid request payload", Details: "Enter a valid email and password."})
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))

	db, err := database.DBConnection()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 500, Message: "database connection failed", Details: "Unable to reach the database right now."})
		return
	}

	// One query for the whole login (before: two queries per login).
	var user models.User
	result := db.Where("LOWER(email) = ? AND deleted_at IS NULL", email).First(&user)
	if result.Error != nil {
		_ = helpers.ValidatePasswords(req.Password, dummyHash)
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 401, Message: "invalid email or password", Details: "Invalid email or password"})
		return
	}

	if user.LockStatus || user.FailedLoginAttempts >= maxFailedLogins {
		w.WriteHeader(http.StatusTooManyRequests)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 429, Message: "account locked", Details: "Too many failed attempts. Reset your password to unlock."})
		return
	}
	if user.Status != "" && user.Status != models.StatusActive {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 403, Message: "account deactivated", Details: "This account is deactivated. Contact a super admin to reactivate it."})
		return
	}

	if err := helpers.ValidatePasswords(req.Password, user.Password); err != nil {
		attempts := user.FailedLoginAttempts + 1
		db.Model(&models.User{}).Where("id = ?", user.ID).Updates(map[string]interface{}{
			"failed_login_attempts": attempts,
			"lock_status":           attempts >= maxFailedLogins,
		})
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 401, Message: "invalid email or password", Details: "Invalid email or password"})
		return
	}

	now := time.Now().UTC()
	db.Model(&models.User{}).Where("id = ?", user.ID).Updates(map[string]interface{}{
		"failed_login_attempts": 0,
		"lock_status":           false,
		"last_login":            now,
	})
	user.LastLogin = now

	token, err := helpers.CreateToken(user.ID, user.Username, user.CreatedAt, user.UpdatedAt, user.LastLogin, user.Status, user.Role)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 500, Message: "server error generating token", Details: "Unable to sign in right now."})
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "jwt_token",
		Value:    token,
		Path:     "/",
		Expires:  time.Now().Add(24 * time.Hour),
		MaxAge:   86400,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    200,
		"message": "login successful",
		"token":   token,
		"user": map[string]interface{}{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
			"role":     user.Role,
			"status":   user.Status,
		},
	})
}

// LogoutHandler clears the HttpOnly authentication cookie
func LogoutHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Revoke the presented token server-side, so a copied token
	// stops working at logout instead of living until expiry.
	raw := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if raw == "" {
		if c, err := r.Cookie("jwt_token"); err == nil {
			raw = strings.TrimSpace(c.Value)
		}
	}
	if raw != "" {
		if claims, err := helpers.ExtractClaimsFromToken(raw); err == nil {
			if jti, ok := claims["jti"].(string); ok && jti != "" {
				if db, err := database.DBConnection(); err == nil {
					exp := time.Now().Add(24 * time.Hour)
					if e, ok := claims["exp"].(float64); ok {
						exp = time.Unix(int64(e), 0)
					}
					db.Exec("INSERT INTO revoked_tokens (jti, expires_at) VALUES (?, ?) ON CONFLICT (jti) DO NOTHING", jti, exp)
					db.Exec("DELETE FROM revoked_tokens WHERE expires_at < NOW()")
				}
			}
		}
	}

	// Clear the jwt_token cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "jwt_token",
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})

	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    200,
		"message": "logged out successfully",
	})
}

// SessionHandler returns dynamic, safe session metadata and a masked token representation.
// CRITICAL: Never exposes the full raw JWT token.
func SessionHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Extract token from context (set by AuthMiddleware) or cookie or header
	rawToken := ""
	if ctxToken, ok := r.Context().Value(middleware.RawTokenKey).(string); ok && ctxToken != "" {
		rawToken = ctxToken
	}

	if rawToken == "" {
		// Fallback check cookie
		if cookie, err := r.Cookie("jwt_token"); err == nil && cookie.Value != "" {
			rawToken = strings.TrimSpace(cookie.Value)
		}
	}

	if rawToken == "" {
		// Fallback check Authorization header
		authHeader := r.Header.Get("Authorization")
		if authHeader != "" {
			rawToken = strings.TrimPrefix(authHeader, "Bearer ")
			rawToken = strings.TrimSpace(rawToken)
		}
	}

	if rawToken == "" {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"authenticated":  false,
			"session_status": "inactive",
			"token_status":   "Missing",
			"message":        "No active session found",
		})
		return
	}

	// Verify token validity and claims
	claims, err := helpers.ExtractClaimsFromToken(rawToken)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"authenticated":  false,
			"session_status": "expired",
			"token_status":   "Invalid or Expired",
			"message":        err.Error(),
		})
		return
	}

	// Compute expiration
	var expTime time.Time
	sessionStatus := "active"
	tokenStatus := "Valid"

	if expFloat, ok := claims["exp"].(float64); ok {
		expTime = time.Unix(int64(expFloat), 0).UTC()
		if expTime.Before(time.Now().UTC()) {
			sessionStatus = "expired"
			tokenStatus = "Expired"
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"authenticated":  false,
				"session_status": sessionStatus,
				"token_status":   tokenStatus,
				"expires_at":     expTime.Format(time.RFC3339),
			})
			return
		}
	}

	// Build masked token: e.g. eyJhbGciOiJIUzUx...••••••••••••••••
	maskedToken := helpers.MaskToken(rawToken)

	userID, _ := claims["user_id"].(float64)
	username, _ := claims["username"].(string)
	role, _ := claims["role"].(string)
	status, _ := claims["status"].(string)

	// Prefer live account metadata populated by AuthMiddleware so role/status changes show immediately.
	uid := uint64(userID)
	if ctxID, ok := r.Context().Value(middleware.UserIDKey).(uint64); ok && ctxID > 0 {
		uid = ctxID
	}
	if ctxUser, ok := r.Context().Value(middleware.UsernameKey).(string); ok && ctxUser != "" {
		username = ctxUser
	}
	if ctxRole, ok := r.Context().Value(middleware.RoleKey).(string); ok && ctxRole != "" {
		role = ctxRole
	}
	if ctxStatus, ok := r.Context().Value(middleware.StatusKey).(string); ok && ctxStatus != "" {
		status = ctxStatus
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"authenticated":  true,
		"token_type":     "Bearer JWT",
		"session_status": sessionStatus,
		"token_status":   tokenStatus,
		"masked_token":   maskedToken, // Safely masked, never raw!
		"expires_at":     expTime.Format(time.RFC3339),
		"user": map[string]interface{}{
			"id":       uid,
			"username": username,
			"role":     role,
			"status":   status,
		},
	})
}

// ProtectedHandler handles access to the protected area
func ProtectedHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Get username from context (set by AuthMiddleware)
	username := ""
	if ctxUser, ok := r.Context().Value(middleware.UsernameKey).(string); ok && ctxUser != "" {
		username = ctxUser
	}

	if username == "" {
		// Fallback to extract from token
		rawToken := ""
		if ctxToken, ok := r.Context().Value(middleware.RawTokenKey).(string); ok {
			rawToken = ctxToken
		}
		if rawToken != "" {
			if u, err := helpers.ExtractUsernameFromToken(rawToken); err == nil {
				username, _ = u.(string)
			}
		}
	}

	if username == "" {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: http.StatusUnauthorized, Message: "unauthorized: invalid session", Details: ""})
		return
	}

	json.NewEncoder(w).Encode(&models.APIResponse{
		Code:    http.StatusOK,
		Message: "Welcome to the protected area",
		Details: username,
	})
}

func VerifyUser(UserName string, db *gorm.DB) (*models.User, error) {
	var user models.User
	res := db.Raw("SELECT username FROM users WHERE username = ?", UserName).Scan(&user)
	if errors.Is(res.Error, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("username doesn't exist")
	}
	if res.Error != nil {
		return nil, fmt.Errorf("error in checking user existence: %s", res.Error)
	}
	return &user, nil
}
