package userhandlers

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"strings"

	"github.com/joho/godotenv"
	"github.com/sangeeth200494/JWT-AUTH_Golang/database"
	"github.com/sangeeth200494/JWT-AUTH_Golang/helpers"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
	"gorm.io/gorm"
)

// bootstrapLockID serializes first-user bootstrap and super-admin protection checks.
const bootstrapLockID int64 = 738291045

// registerRequest is a whitelist DTO. Decoding directly into models.User would
// let a caller set role/status/id (mass assignment) and register as super admin.
type registerRequest struct {
	Username    string `json:"username"`
	Email       string `json:"email"`
	Password    string `json:"password"`
	FullName    string `json:"full_name"`
	PhoneNumber string `json:"phone_number"`
}

func validateEmailAddress(email string) bool {
	addr, err := mail.ParseAddress(email)
	return err == nil && addr.Address == email && strings.Contains(addr.Address, "@")
}

func mapUniqueConstraintError(err error, username, email string) (int, string) {
	rawErr := err.Error()
	if strings.Contains(rawErr, "users_username_key") {
		return http.StatusConflict, "Username '" + username + "' is already taken. Please choose another."
	}
	if strings.Contains(rawErr, "users_email_key") {
		return http.StatusConflict, "Email '" + email + "' is already registered. Sign in or reset your password."
	}
	return http.StatusBadRequest, "Unable to save user with the provided details."
}

func RegisterUser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req registerRequest
	_ = godotenv.Load()

	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "invalid request body", Details: "Please provide valid JSON data."})
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	req.FullName = strings.TrimSpace(req.FullName)
	req.PhoneNumber = strings.TrimSpace(req.PhoneNumber)

	if req.Username == "" || req.Email == "" || req.Password == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "validation failed", Details: "Username, email, and password are required."})
		return
	}

	if !validateEmailAddress(req.Email) {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "validation failed", Details: "Enter a valid email address."})
		return
	}

	if err := helpers.ValidatePasswordStrength(req.Password); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "validation failed", Details: err.Error()})
		return
	}

	db, err := database.DBConnection()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 500, Message: "database connection failed", Details: "Unable to reach the database right now."})
		return
	}
	defer database.DBC(db)

	hashedPassword, err := helpers.HashPassword(req.Password)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 500, Message: "error hashing password", Details: "Unable to process registration."})
		return
	}

	// Role/status are strictly controlled by the server:
	// The very first account in an empty system becomes super_admin;
	// every subsequent public signup is always created as a regular user.
	user := models.User{
		Username:    req.Username,
		Email:       req.Email,
		Password:    hashedPassword,
		FullName:    req.FullName,
		PhoneNumber: req.PhoneNumber,
		Status:      models.StatusActive,
		Role:        models.RoleUser,
	}

	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", bootstrapLockID).Error; err != nil {
			return err
		}
		var count int64
		if err := tx.Model(&models.User{}).Where("deleted_at IS NULL").Count(&count).Error; err != nil {
			return err
		}
		if count == 0 {
			user.Role = models.RoleSuperAdmin
		}
		return tx.Create(&user).Error
	})
	if err != nil {
		status, friendlyMsg := mapUniqueConstraintError(err, req.Username, req.Email)
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: status, Message: "registering user failed", Details: friendlyMsg})
		return
	}

	msg := "user registered successfully"
	if user.Role == models.RoleSuperAdmin {
		msg = "super admin account created successfully"
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    201,
		"message": msg,
		"details": user.ID,
		"role":    user.Role,
		"data":    models.ToPublicUser(user),
	})
}
