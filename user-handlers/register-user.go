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

func RegisterUser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var user models.User
	_ = godotenv.Load()

	err := json.NewDecoder(r.Body).Decode(&user)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "invalid request body", Details: "Please provide valid JSON data."})
		return
	}

	user.Username = strings.TrimSpace(user.Username)
	user.Email = strings.ToLower(strings.TrimSpace(user.Email))
	user.FullName = strings.TrimSpace(user.FullName)
	user.PhoneNumber = strings.TrimSpace(user.PhoneNumber)

	if user.Username == "" || user.Email == "" || user.Password == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "validation failed", Details: "Username, email, and password are required."})
		return
	}

	if addr, err := mail.ParseAddress(user.Email); err != nil || addr.Address != user.Email {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "validation failed", Details: "Enter a valid email address."})
		return
	}

	if len(user.Password) < 8 || len(user.Password) > 72 {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "validation failed", Details: "Password must be between 8 and 72 characters."})
		return
	}
	var hasLetter, hasNumber bool
	for _, ch := range user.Password {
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

	hashedPassword, err := helpers.HashPassword(user.Password)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 500, Message: "error hashing password", Details: "Unable to process registration."})
		return
	}
	user.Password = hashedPassword

	result := db.Create(&user)
	if result.Error != nil {
		rawErr := result.Error.Error()
		status := http.StatusBadRequest
		friendlyMsg := "Unable to register user with the provided details."
		if strings.Contains(rawErr, "users_username_key") {
			status = http.StatusConflict
			friendlyMsg = "Username '" + user.Username + "' is already taken. Please choose another."
		} else if strings.Contains(rawErr, "users_email_key") {
			status = http.StatusConflict
			friendlyMsg = "Email '" + user.Email + "' is already registered. Sign in or reset your password."
		}
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: status, Message: "registering user failed", Details: friendlyMsg})
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(&models.APIResponse{Code: 201, Message: "user registered successfully", Details: user.ID})
}
