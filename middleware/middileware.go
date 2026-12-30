package middleware

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/joho/godotenv"
	"github.com/sangeeth200494/JWT-AUTH_Golang/database"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
)

// ContextKey defines a custom type for context keys to prevent collisions
type ContextKey string

const (
	UserIDKey   ContextKey = "user_id"
	UsernameKey ContextKey = "username"
	RoleKey     ContextKey = "role"
	StatusKey   ContextKey = "status"
	ExpKey      ContextKey = "exp"
	RawTokenKey ContextKey = "raw_token"
)

// AuthState represents the live authorization state for a user looked up from storage.
type AuthState struct {
	Exists           bool
	Deleted          bool
	Revoked          bool
	Username         string
	Role             string
	Status           string
	TokensValidAfter sql.NullTime
}

// AuthStateChecker resolves live token revocation and user role/status state.
type AuthStateChecker func(userID uint64, jti string) (AuthState, error)

var (
	authCheckerMu sync.RWMutex
	authChecker   AuthStateChecker
)

// SetAuthChecker overrides the live DB auth state lookup (used in unit tests).
// Pass nil to restore the default PostgreSQL-backed lookup.
func SetAuthChecker(fn AuthStateChecker) {
	authCheckerMu.Lock()
	defer authCheckerMu.Unlock()
	authChecker = fn
}

func getAuthChecker() AuthStateChecker {
	authCheckerMu.RLock()
	defer authCheckerMu.RUnlock()
	if authChecker != nil {
		return authChecker
	}
	return defaultAuthStateLookup
}

func defaultAuthStateLookup(userID uint64, jti string) (AuthState, error) {
	db, err := database.DBConnection()
	if err != nil {
		return AuthState{}, err
	}

	var state AuthState
	if jti != "" {
		var count int64
		if err := db.Table("revoked_tokens").Where("jti = ?", jti).Count(&count).Error; err == nil && count > 0 {
			state.Revoked = true
			return state, nil
		}
	}

	if userID == 0 {
		return state, nil
	}

	var row struct {
		Username         string
		Role             string
		Status           string
		TokensValidAfter sql.NullTime
		DeletedAt        sql.NullTime
	}
	res := db.Table("users").
		Select("username, role, status, tokens_valid_after, deleted_at").
		Where("id = ?", userID).
		Limit(1).
		Scan(&row)
	if res.Error != nil {
		return AuthState{}, res.Error
	}
	if res.RowsAffected == 0 {
		return AuthState{Exists: false}, nil
	}

	state.Exists = true
	state.Deleted = row.DeletedAt.Valid
	state.Username = row.Username
	state.Role = row.Role
	state.Status = row.Status
	state.TokensValidAfter = row.TokensValidAfter
	return state, nil
}

func init() {
	godotenv.Load()
}

func writeAuthJSON(w http.ResponseWriter, status int, message, details string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(&models.APIResponse{
		Code:    status,
		Message: message,
		Details: details,
	})
}

// AuthMiddleware validates JWT authentication from Authorization header OR secure HttpOnly cookie
func AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenString := ""

		// 1. Check Authorization header
		authHeader := r.Header.Get("Authorization")
		if authHeader != "" {
			tokenString = strings.TrimPrefix(authHeader, "Bearer ")
			tokenString = strings.TrimSpace(tokenString)
		}

		// 2. Fall back to secure HttpOnly cookie
		if tokenString == "" {
			if cookie, err := r.Cookie("jwt_token"); err == nil && cookie.Value != "" {
				tokenString = strings.TrimSpace(cookie.Value)
			}
		}

		// If still missing, reject with 401
		if tokenString == "" {
			writeAuthJSON(w, http.StatusUnauthorized, "Unauthorized: No authentication token provided", "Authentication required via Bearer token or session cookie")
			return
		}

		// Parse and validate the JWT token using jwt/v5
		secret := []byte(os.Getenv("JWT_SECRET"))
		if len(secret) < 32 {
			writeAuthJSON(w, http.StatusInternalServerError, "server misconfigured", "")
			return
		}
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return secret, nil
		})

		if err != nil || !token.Valid {
			writeAuthJSON(w, http.StatusUnauthorized, "Unauthorized: Invalid or expired token", "Token validation failed")
			return
		}

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			writeAuthJSON(w, http.StatusUnauthorized, "Unauthorized: Invalid token claims", "")
			return
		}

		// Expiration is required: a token without exp must not live forever.
		exp, hasExp := claims["exp"].(float64)
		if !hasExp {
			writeAuthJSON(w, http.StatusUnauthorized, "Unauthorized: Token has no expiry", "")
			return
		}
		if int64(exp) < time.Now().Unix() {
			writeAuthJSON(w, http.StatusUnauthorized, "Unauthorized: Token has expired", "Session expired, please sign in again")
			return
		}

		// Extract values safely
		userIDFloat, _ := claims["user_id"].(float64)
		userID := uint64(userIDFloat)
		username, _ := claims["username"].(string)
		status, _ := claims["status"].(string)
		role, _ := claims["role"].(string)
		jti, _ := claims["jti"].(string)

		// Revocation and live account check: logged-out tokens, deleted accounts,
		// deactivated accounts, and tokens issued before a password reset or
		// deactivation must stop working immediately, and role changes take effect live.
		isDemo := os.Getenv("ENABLE_DEMO_TOKEN") == "true" && username == "demo_user"
		if !isDemo {
			if state, err := getAuthChecker()(userID, jti); err == nil {
				if state.Revoked {
					writeAuthJSON(w, http.StatusUnauthorized, "Unauthorized: Token has been revoked", "Session ended, please sign in again")
					return
				}
				if userID > 0 {
					if !state.Exists || state.Deleted {
						writeAuthJSON(w, http.StatusUnauthorized, "Unauthorized: Account no longer exists", "Your account has been removed. Please contact a super admin.")
						return
					}
					if state.TokensValidAfter.Valid {
						if iat, ok := claims["iat"].(float64); !ok || int64(iat) < state.TokensValidAfter.Time.Unix() {
							writeAuthJSON(w, http.StatusUnauthorized, "Unauthorized: Session ended, please sign in again", "Your session was invalidated. Please sign in again.")
							return
						}
					}
					if state.Status != "" && state.Status != models.StatusActive {
						writeAuthJSON(w, http.StatusForbidden, "account deactivated", "This account has been deactivated. Contact a super admin to reactivate it.")
						return
					}
					if state.Username != "" {
						username = state.Username
					}
					if state.Role != "" {
						role = state.Role
					}
					if state.Status != "" {
						status = state.Status
					}
				}
			}
		}

		// Chain context values
		ctx := context.WithValue(r.Context(), UserIDKey, userID)
		ctx = context.WithValue(ctx, UsernameKey, username)
		ctx = context.WithValue(ctx, RoleKey, role)
		ctx = context.WithValue(ctx, StatusKey, status)
		ctx = context.WithValue(ctx, RawTokenKey, tokenString)

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireSuperAdmin allows only authenticated users whose live role is super_admin.
func RequireSuperAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role, _ := r.Context().Value(RoleKey).(string)
		if !models.IsSuperAdmin(role) {
			writeAuthJSON(w, http.StatusForbidden, "forbidden", "Super admin access is required.")
			return
		}
		next.ServeHTTP(w, r)
	})
}
