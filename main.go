package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/sangeeth200494/JWT-AUTH_Golang/helpers"
	"github.com/sangeeth200494/JWT-AUTH_Golang/login"
	"github.com/sangeeth200494/JWT-AUTH_Golang/metrics"
	"github.com/sangeeth200494/JWT-AUTH_Golang/middleware"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
	"github.com/sangeeth200494/JWT-AUTH_Golang/passwordreset"
	userhandlers "github.com/sangeeth200494/JWT-AUTH_Golang/user-handlers"
)

// corsMiddleware allows only allowlisted origins (ALLOWED_ORIGINS, comma-separated).
// Never reflect an arbitrary Origin together with credentials: any website could
// then call the API with the logged-in user's cookie.
func corsMiddleware(next http.Handler) http.Handler {
	allowed := map[string]bool{
		"http://localhost:4000": true,
		"http://127.0.0.1:4000": true,
	}
	for _, o := range strings.Split(os.Getenv("ALLOWED_ORIGINS"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			allowed[o] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && allowed[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// demoTokenHandler provides a convenience endpoint to test JWT authentication even when PostgreSQL is offline
func demoTokenHandler(w http.ResponseWriter, r *http.Request) {
	// Demo admin tokens must never be available in production.
	if os.Getenv("ENABLE_DEMO_TOKEN") != "true" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	now := time.Now()
	token, err := helpers.CreateToken(1, "demo_user", now, now, now, models.StatusActive, models.RoleUser)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"code":    500,
			"message": "failed to generate demo token",
			"details": err.Error(),
		})
		return
	}

	// Set HttpOnly cookie for session testing
	http.SetCookie(w, &http.Cookie{
		Name:     "jwt_token",
		Value:    token,
		Path:     "/",
		Expires:  now.Add(24 * time.Hour),
		MaxAge:   86400,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    200,
		"message": "demo token generated successfully",
		"token":   token,
		"user": map[string]interface{}{
			"id":       1,
			"username": "demo_user",
			"role":     models.RoleUser,
			"status":   models.StatusActive,
		},
	})
}

func main() {
	if _, err := helpers.JWTSecret(); err != nil {
		log.Fatalf("refusing to start: %v", err)
	}
	router := mux.NewRouter()
	router.Use(metrics.Middleware)

	// Prometheus metrics endpoint (scraped by Prometheus inside Docker)
	router.Handle("/metrics", metrics.Handler()).Methods("GET")

	// Public API Endpoints
	router.HandleFunc("/Home", login.Home).Methods("GET")
	router.HandleFunc("/login", login.LoginHandler).Methods("POST")
	router.HandleFunc("/logout", login.LogoutHandler).Methods("POST", "GET")
	router.HandleFunc("/api/v1/auth/logout", login.LogoutHandler).Methods("POST", "GET")
	router.HandleFunc("/api/v1/auth/bootstrap-status", userhandlers.BootstrapStatus).Methods("GET")
	router.HandleFunc("/users", userhandlers.RegisterUser).Methods("POST")
	router.HandleFunc("/forgot-password", passwordreset.RequestCode).Methods("POST")
	router.HandleFunc("/forgot-password/verify", passwordreset.VerifyCode).Methods("POST")
	router.HandleFunc("/forgot-password/reset", passwordreset.ResetPassword).Methods("POST")
	router.HandleFunc("/demo-token", demoTokenHandler).Methods("GET", "POST")

	// Protected API Routes (Protected by AuthMiddleware)
	privateRouter := router.PathPrefix("/").Subrouter()
	privateRouter.Use(middleware.AuthMiddleware)
	privateRouter.HandleFunc("/users/{id:[0-9]+}", userhandlers.RetrieveUserByID).Methods("GET")
	privateRouter.HandleFunc("/protected", login.ProtectedHandler).Methods("GET")
	privateRouter.HandleFunc("/api/v1/auth/session", login.SessionHandler).Methods("GET")
	privateRouter.HandleFunc("/auth/session", login.SessionHandler).Methods("GET")

	// Super Admin Only Routes
	superAdminRouter := privateRouter.PathPrefix("/").Subrouter()
	superAdminRouter.Use(middleware.RequireSuperAdmin)
	superAdminRouter.HandleFunc("/users", userhandlers.ListUsers).Methods("GET")
	superAdminRouter.HandleFunc("/admin/users", userhandlers.ListUsers).Methods("GET")
	superAdminRouter.HandleFunc("/admin/users", userhandlers.CreateUserByAdmin).Methods("POST")
	superAdminRouter.HandleFunc("/admin/users/{id:[0-9]+}", userhandlers.RetrieveUserByID).Methods("GET")
	superAdminRouter.HandleFunc("/admin/users/{id:[0-9]+}", userhandlers.UpdateUser).Methods("PUT", "PATCH")
	superAdminRouter.HandleFunc("/admin/users/{id:[0-9]+}/status", userhandlers.UpdateUserStatus).Methods("PUT", "PATCH")
	superAdminRouter.HandleFunc("/admin/users/{id:[0-9]+}/role", userhandlers.UpdateUserRole).Methods("PUT", "PATCH")
	superAdminRouter.HandleFunc("/admin/users/{id:[0-9]+}", userhandlers.DeleteUser).Methods("DELETE")

	// Static UI Server with no-cache headers during active development
	staticFileServer := http.FileServer(http.Dir("./static"))
	noCache := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			w.Header().Set("Pragma", "no-cache")
			w.Header().Set("Expires", "0")
			h.ServeHTTP(w, r)
		})
	}
	router.PathPrefix("/static/").Handler(http.StripPrefix("/static/", noCache(staticFileServer)))

	// Direct UI Page Routes for Browser
	serveApp := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		http.ServeFile(w, r, "./static/index.html")
	}
	router.HandleFunc("/", serveApp).Methods("GET")
	router.HandleFunc("/login", serveApp).Methods("GET")
	router.HandleFunc("/dashboard", serveApp).Methods("GET")
	router.HandleFunc("/register", serveApp).Methods("GET")
	router.HandleFunc("/forgot", serveApp).Methods("GET")

	log.Println(":Listening on :4000")
	err := http.ListenAndServe(":4000", corsMiddleware(router))
	if err != nil {
		fmt.Println("Could not start the server", err)
	}
}
