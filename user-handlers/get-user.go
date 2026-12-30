package userhandlers

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/gorilla/mux"
	"github.com/sangeeth200494/JWT-AUTH_Golang/database"
	"github.com/sangeeth200494/JWT-AUTH_Golang/middleware"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
)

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

	// Only the user themselves or a super admin may view a profile (email/phone).
	callerID, _ := r.Context().Value(middleware.UserIDKey).(uint64)
	callerRole, _ := r.Context().Value(middleware.RoleKey).(string)
	if callerID != id && !models.IsSuperAdmin(callerRole) {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 403, Message: "forbidden", Details: "Only the account owner or a super admin can view this profile."})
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
	result := db.Select("id, username, email, full_name, phone_number, status, role, created_at, updated_at, last_login").
		Where("deleted_at IS NULL").
		First(&user, id)
	if result.Error != nil {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(&models.APIResponse{Code: 404, Message: "user not found", Details: "No account exists for this ID."})
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    200,
		"message": "user retrieved successfully",
		"data":    models.ToPublicUser(user),
	})
}
