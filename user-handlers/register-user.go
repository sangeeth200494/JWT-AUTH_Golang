package userhandlers

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"strings"
	"unicode"

	"github.com/joho/godotenv"
	"github.com/sangeeth200494/JWT-AUTH_Golang/database"
	"github.com/sangeeth200494/JWT-AUTH_Golang/helpers"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
)

// registerRequest is a whitelist DTO. Decoding directly into models.User would
// let a caller set role/status/id (mass assignment) and register as admin.
type registerRequest struct {
	Username    string `json:"username"`
	Email       string `json:"email"`
	Password    string `json:"password"`
	FullName    string `json:"full_name"`
	PhoneNumber string `json:"phone_number"`
}

func RegisterUser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req registerRequest
	_ = godotenv.Load()

	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	if err != nil {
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

	if addr, err := mail.ParseAddress(req.Email); err != nil || addr.Address != req.Email {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "validation failed", Details: "Enter a valid email address."})
		return
	}

	if len(req.Password) < 8 || len(req.Password) > 72 {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "validation failed", Details: "Password must be between 8 and 72 characters."})
		return
	}
	var hasLetter, hasNumber bool
	for _, ch := range req.Password {
		if unicode.IsLetter(ch) {
			hasLetter = true
		}
		if unicode.IsNumber(ch) {
			hasNumber = true
		}
	}
	if !hasLetter || !hasNumber {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "validation failed", Details: "Password must include at least one letter and one number."})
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
	// Role/status are set by the server, never by the caller.
	user := models.User{
		Username:    req.Username,
		Email:       req.Email,
		Password:    hashedPassword,
		FullName:    req.FullName,
		PhoneNumber: req.PhoneNumber,
		Status:      "active",
		Role:        "user",
	}

	result := db.Create(&user)
	if result.Error != nil {
		rawErr := result.Error.Error()
		status := http.StatusBadRequest
		friendlyMsg := "Unable to register user with the provided details."
		if strings.Contains(rawErr, "users_username_key") {
			status = http.StatusConflict
			friendlyMsg = "Username '" + req.Username + "' is already taken. Please choose another."
		} else if strings.Contains(rawErr, "users_email_key") {
			status = http.StatusConflict
			friendlyMsg = "Email '" + req.Email + "' is already registered. Sign in or reset your password."
		}
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: status, Message: "registering user failed", Details: friendlyMsg})
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(&models.APIResponse{Code: 201, Message: "user registered successfully", Details: user.ID})
}
