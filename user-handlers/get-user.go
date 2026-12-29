package userhandlers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/mux"
	"github.com/sangeeth200494/JWT-AUTH_Golang/database"
	"github.com/sangeeth200494/JWT-AUTH_Golang/middleware"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
)

type publicUser struct {
	ID          uint64    `json:"id"`
	Username    string    `json:"username"`
	Email       string    `json:"email"`
	FullName    string    `json:"full_name"`
	PhoneNumber string    `json:"phone_number"`
	Status      string    `json:"status"`
	Role        string    `json:"role"`
	CreatedAt   time.Time `json:"created_at"`
	LastLogin   time.Time `json:"last_login"`
}

func RetrieveUserByID(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	vars := mux.Vars(r)
	idStr := vars["id"]

	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 400, Message: "invalid user id", Details: err.Error()})
		return
	}

	// Only the user themselves or an admin may view a profile (email/phone).
	callerID, _ := r.Context().Value(middleware.UserIDKey).(uint64)
	callerRole, _ := r.Context().Value(middleware.RoleKey).(string)
	if callerID != id && callerRole != "admin" {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 403, Message: "forbidden", Details: "You can only view your own profile."})
		return
	}

	db, err := database.DBConnection()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 500, Message: "database connection failed", Details: "Unable to reach the database right now."})
		return
	}
	defer database.DBC(db)

	var user models.User
	result := db.Select("id, username, email, full_name, phone_number, status, role, created_at, last_login").
		Where("deleted_at IS NULL").
		First(&user, id)
	if result.Error != nil {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 404, Message: "user not found", Details: "No active account exists for this ID."})
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    200,
		"message": "user retrieved successfully",
		"data": publicUser{
			ID:          user.ID,
			Username:    user.Username,
			Email:       user.Email,
			FullName:    user.FullName,
			PhoneNumber: user.PhoneNumber,
			Status:      user.Status,
			Role:        user.Role,
			CreatedAt:   user.CreatedAt,
			LastLogin:   user.LastLogin,
		},
	})
}
