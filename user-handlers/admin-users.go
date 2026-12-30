package userhandlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/sangeeth200494/JWT-AUTH_Golang/database"
	"github.com/sangeeth200494/JWT-AUTH_Golang/helpers"
	"github.com/sangeeth200494/JWT-AUTH_Golang/middleware"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type adminCreateUserRequest struct {
	Username    string `json:"username"`
	Email       string `json:"email"`
	Password    string `json:"password"`
	FullName    string `json:"full_name"`
	PhoneNumber string `json:"phone_number"`
	Role        string `json:"role"`
	Status      string `json:"status"`
}

type adminUpdateUserRequest struct {
	Username    *string `json:"username"`
	Email       *string `json:"email"`
	FullName    *string `json:"full_name"`
	PhoneNumber *string `json:"phone_number"`
	Role        *string `json:"role"`
	Status      *string `json:"status"`
}

type statusUpdateRequest struct {
	Status string `json:"status"`
}

type roleUpdateRequest struct {
	Role string `json:"role"`
}

type usersSummary struct {
	Total       int64 `json:"total"`
	Active      int64 `json:"active"`
	Deactive    int64 `json:"deactive"`
	SuperAdmins int64 `json:"super_admins"`
	Managers    int64 `json:"managers"`
	Users       int64 `json:"users"`
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dest interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dest); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func writeError(w http.ResponseWriter, code int, message, details string) {
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(&models.APIResponse{Code: code, Message: message, Details: details})
}

func parseIDParam(r *http.Request) (uint64, error) {
	idStr := mux.Vars(r)["id"]
	return strconv.ParseUint(idStr, 10, 64)
}

func countActiveSuperAdmins(tx *gorm.DB) (int64, error) {
	var count int64
	err := tx.Model(&models.User{}).
		Where("role = ? AND status = ? AND deleted_at IS NULL", models.RoleSuperAdmin, models.StatusActive).
		Count(&count).Error
	return count, err
}

// BootstrapStatus reports whether the system has no users yet and needs its first super admin.
func BootstrapStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db, err := database.DBConnection()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database connection failed", "Unable to reach the database right now.")
		return
	}
	defer database.DBC(db)

	var count int64
	if err := db.Model(&models.User{}).Where("deleted_at IS NULL").Count(&count).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "query failed", "Unable to check setup status right now.")
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":              200,
		"needs_super_admin": count == 0,
	})
}

// ListUsers returns all users (super_admin only) with optional search, role, and status filters.
func ListUsers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if role, _ := r.Context().Value(middleware.RoleKey).(string); !models.IsSuperAdmin(role) {
		writeError(w, http.StatusForbidden, "forbidden", "Super admin access is required.")
		return
	}

	q := r.URL.Query()
	search := strings.TrimSpace(q.Get("search"))
	roleFilterRaw := strings.TrimSpace(q.Get("role"))
	statusFilterRaw := strings.TrimSpace(q.Get("status"))

	roleFilter := ""
	if roleFilterRaw != "" {
		normalized, ok := models.NormalizeRole(roleFilterRaw)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid role filter", "Role must be user, manager, or super_admin.")
			return
		}
		roleFilter = normalized
	}

	statusFilter := ""
	if statusFilterRaw != "" {
		normalized, ok := models.NormalizeStatus(statusFilterRaw)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid status filter", "Status must be active or deactive.")
			return
		}
		statusFilter = normalized
	}

	db, err := database.DBConnection()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database connection failed", "Unable to reach the database right now.")
		return
	}
	defer database.DBC(db)

	query := db.Model(&models.User{}).
		Select("id, username, email, full_name, phone_number, status, role, created_at, updated_at, last_login").
		Where("deleted_at IS NULL")

	if roleFilter != "" {
		query = query.Where("role = ?", roleFilter)
	}
	if statusFilter != "" {
		query = query.Where("status = ?", statusFilter)
	}
	if search != "" {
		pattern := "%" + search + "%"
		query = query.Where("username ILIKE ? OR email ILIKE ? OR COALESCE(full_name, '') ILIKE ?", pattern, pattern, pattern)
	}

	var users []models.User
	if err := query.Order("id ASC").Find(&users).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "failed to fetch users", "Unable to retrieve users right now.")
		return
	}

	var allUsers []struct {
		Role   string
		Status string
	}
	var summary usersSummary
	if err := db.Model(&models.User{}).Select("role, status").Where("deleted_at IS NULL").Scan(&allUsers).Error; err == nil {
		summary.Total = int64(len(allUsers))
		for _, u := range allUsers {
			switch u.Status {
			case models.StatusActive:
				summary.Active++
			case models.StatusDeactive:
				summary.Deactive++
			}
			switch u.Role {
			case models.RoleSuperAdmin:
				summary.SuperAdmins++
			case models.RoleManager:
				summary.Managers++
			case models.RoleUser:
				summary.Users++
			}
		}
	}

	publicUsers := make([]models.PublicUser, 0, len(users))
	for _, u := range users {
		publicUsers = append(publicUsers, models.ToPublicUser(u))
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    200,
		"message": "users retrieved successfully",
		"count":   len(publicUsers),
		"summary": summary,
		"data":    publicUsers,
	})
}

// CreateUserByAdmin lets a super_admin create a new user with an explicit role and status.
func CreateUserByAdmin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if role, _ := r.Context().Value(middleware.RoleKey).(string); !models.IsSuperAdmin(role) {
		writeError(w, http.StatusForbidden, "forbidden", "Only a super admin can create users and assign roles.")
		return
	}

	var req adminCreateUserRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body", "Please provide valid JSON data.")
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	req.FullName = strings.TrimSpace(req.FullName)
	req.PhoneNumber = strings.TrimSpace(req.PhoneNumber)

	if req.Username == "" || req.Email == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "validation failed", "Username, email, and password are required.")
		return
	}
	if !validateEmailAddress(req.Email) {
		writeError(w, http.StatusBadRequest, "validation failed", "Enter a valid email address.")
		return
	}
	if err := helpers.ValidatePasswordStrength(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, "validation failed", err.Error())
		return
	}

	role := models.RoleUser
	if strings.TrimSpace(req.Role) != "" {
		normalized, ok := models.NormalizeRole(req.Role)
		if !ok {
			writeError(w, http.StatusBadRequest, "validation failed", "Role must be user, manager, or super_admin.")
			return
		}
		role = normalized
	}

	status := models.StatusActive
	if strings.TrimSpace(req.Status) != "" {
		normalized, ok := models.NormalizeStatus(req.Status)
		if !ok {
			writeError(w, http.StatusBadRequest, "validation failed", "Status must be active or deactive.")
			return
		}
		status = normalized
	}

	db, err := database.DBConnection()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database connection failed", "Unable to reach the database right now.")
		return
	}
	defer database.DBC(db)

	hashedPassword, err := helpers.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "error hashing password", "Unable to create user right now.")
		return
	}

	now := time.Now().UTC()
	user := models.User{
		Username:    req.Username,
		Email:       req.Email,
		Password:    hashedPassword,
		FullName:    req.FullName,
		PhoneNumber: req.PhoneNumber,
		Role:        role,
		Status:      status,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if err := db.Create(&user).Error; err != nil {
		code, msg := mapUniqueConstraintError(err, req.Username, req.Email)
		writeError(w, code, "creating user failed", msg)
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    201,
		"message": "user created successfully",
		"data":    models.ToPublicUser(user),
	})
}

type httpCodedError struct {
	code    int
	message string
	details string
}

func (e *httpCodedError) Error() string { return e.message }

// UpdateUser lets a super_admin update user profile fields, role, and/or status.
func UpdateUser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	callerID, _ := r.Context().Value(middleware.UserIDKey).(uint64)
	callerRole, _ := r.Context().Value(middleware.RoleKey).(string)
	if !models.IsSuperAdmin(callerRole) {
		writeError(w, http.StatusForbidden, "forbidden", "Super admin access is required.")
		return
	}

	id, err := parseIDParam(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid user id", err.Error())
		return
	}

	var req adminUpdateUserRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body", "Please provide valid JSON data.")
		return
	}
	if req.Username == nil && req.Email == nil && req.FullName == nil &&
		req.PhoneNumber == nil && req.Role == nil && req.Status == nil {
		writeError(w, http.StatusBadRequest, "validation failed", "Provide at least one field to update.")
		return
	}

	updates := map[string]interface{}{}
	var newRole *string
	var newStatus *string

	if req.Username != nil {
		u := strings.TrimSpace(*req.Username)
		if u == "" {
			writeError(w, http.StatusBadRequest, "validation failed", "Username cannot be empty.")
			return
		}
		updates["username"] = u
	}
	if req.Email != nil {
		em := strings.ToLower(strings.TrimSpace(*req.Email))
		if !validateEmailAddress(em) {
			writeError(w, http.StatusBadRequest, "validation failed", "Enter a valid email address.")
			return
		}
		updates["email"] = em
	}
	if req.FullName != nil {
		updates["full_name"] = strings.TrimSpace(*req.FullName)
	}
	if req.PhoneNumber != nil {
		updates["phone_number"] = strings.TrimSpace(*req.PhoneNumber)
	}
	if req.Role != nil {
		normalized, ok := models.NormalizeRole(*req.Role)
		if !ok {
			writeError(w, http.StatusBadRequest, "validation failed", "Role must be user, manager, or super_admin.")
			return
		}
		newRole = &normalized
		updates["role"] = normalized
	}
	if req.Status != nil {
		normalized, ok := models.NormalizeStatus(*req.Status)
		if !ok {
			writeError(w, http.StatusBadRequest, "validation failed", "Status must be active or deactive.")
			return
		}
		newStatus = &normalized
		updates["status"] = normalized
	}

	db, err := database.DBConnection()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database connection failed", "Unable to reach the database right now.")
		return
	}
	defer database.DBC(db)

	updatedUser, err := applyUserUpdate(db, id, callerID, updates, newRole, newStatus)
	if err != nil {
		var coded *httpCodedError
		if errors.As(err, &coded) {
			writeError(w, coded.code, coded.message, coded.details)
			return
		}
		usernameForErr := ""
		emailForErr := ""
		if v, ok := updates["username"].(string); ok {
			usernameForErr = v
		}
		if v, ok := updates["email"].(string); ok {
			emailForErr = v
		}
		code, msg := mapUniqueConstraintError(err, usernameForErr, emailForErr)
		writeError(w, code, "updating user failed", msg)
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    200,
		"message": "user updated successfully",
		"data":    models.ToPublicUser(updatedUser),
	})
}

// UpdateUserStatus toggles or sets a user's status between active and deactive (super_admin only).
func UpdateUserStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	callerID, _ := r.Context().Value(middleware.UserIDKey).(uint64)
	callerRole, _ := r.Context().Value(middleware.RoleKey).(string)
	if !models.IsSuperAdmin(callerRole) {
		writeError(w, http.StatusForbidden, "forbidden", "Super admin access is required.")
		return
	}

	id, err := parseIDParam(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid user id", err.Error())
		return
	}

	var req statusUpdateRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body", "Provide {\"status\": \"active\"} or {\"status\": \"deactive\"}.")
		return
	}
	status, ok := models.NormalizeStatus(req.Status)
	if !ok {
		writeError(w, http.StatusBadRequest, "validation failed", "Status must be active or deactive.")
		return
	}

	db, err := database.DBConnection()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database connection failed", "Unable to reach the database right now.")
		return
	}
	defer database.DBC(db)

	updatedUser, err := applyUserUpdate(db, id, callerID, map[string]interface{}{"status": status}, nil, &status)
	if err != nil {
		var coded *httpCodedError
		if errors.As(err, &coded) {
			writeError(w, coded.code, coded.message, coded.details)
			return
		}
		writeError(w, http.StatusInternalServerError, "updating status failed", "Unable to update user status right now.")
		return
	}

	msg := "user activated successfully"
	if status == models.StatusDeactive {
		msg = "user deactivated successfully"
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    200,
		"message": msg,
		"data":    models.ToPublicUser(updatedUser),
	})
}

// UpdateUserRole assigns a new role (user, manager, super_admin) to an existing user (super_admin only).
func UpdateUserRole(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	callerID, _ := r.Context().Value(middleware.UserIDKey).(uint64)
	callerRole, _ := r.Context().Value(middleware.RoleKey).(string)
	if !models.IsSuperAdmin(callerRole) {
		writeError(w, http.StatusForbidden, "forbidden", "Only a super admin can assign user roles.")
		return
	}

	id, err := parseIDParam(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid user id", err.Error())
		return
	}

	var req roleUpdateRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body", "Provide {\"role\": \"user\" | \"manager\" | \"super_admin\"}.")
		return
	}
	role, ok := models.NormalizeRole(req.Role)
	if !ok {
		writeError(w, http.StatusBadRequest, "validation failed", "Role must be user, manager, or super_admin.")
		return
	}

	db, err := database.DBConnection()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database connection failed", "Unable to reach the database right now.")
		return
	}
	defer database.DBC(db)

	updatedUser, err := applyUserUpdate(db, id, callerID, map[string]interface{}{"role": role}, &role, nil)
	if err != nil {
		var coded *httpCodedError
		if errors.As(err, &coded) {
			writeError(w, coded.code, coded.message, coded.details)
			return
		}
		writeError(w, http.StatusInternalServerError, "updating role failed", "Unable to update user role right now.")
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"code":    200,
		"message": "user role updated successfully",
		"data":    models.ToPublicUser(updatedUser),
	})
}

func applyUserUpdate(db *gorm.DB, id, callerID uint64, updates map[string]interface{}, newRole, newStatus *string) (models.User, error) {
	var updated models.User
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", bootstrapLockID).Error; err != nil {
			return err
		}

		var target models.User
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ? AND deleted_at IS NULL", id).
			First(&target).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return &httpCodedError{code: http.StatusNotFound, message: "user not found", details: "No account exists for this ID."}
			}
			return err
		}

		if callerID == id {
			if newRole != nil && *newRole != models.RoleSuperAdmin {
				return &httpCodedError{code: http.StatusBadRequest, message: "action not allowed", details: "You cannot remove your own super admin role."}
			}
			if newStatus != nil && *newStatus == models.StatusDeactive {
				return &httpCodedError{code: http.StatusBadRequest, message: "action not allowed", details: "You cannot deactivate your own account."}
			}
		}

		wouldLoseActiveSuperAdmin := target.Role == models.RoleSuperAdmin && target.Status == models.StatusActive &&
			((newRole != nil && *newRole != models.RoleSuperAdmin) || (newStatus != nil && *newStatus == models.StatusDeactive))
		if wouldLoseActiveSuperAdmin {
			count, err := countActiveSuperAdmins(tx)
			if err != nil {
				return err
			}
			if count <= 1 {
				return &httpCodedError{code: http.StatusBadRequest, message: "action not allowed", details: "At least one active super admin must remain in the system."}
			}
		}

		now := time.Now().UTC()
		updates["updated_at"] = now

		if newStatus != nil {
			if *newStatus == models.StatusDeactive {
				updates["tokens_valid_after"] = now
			} else if *newStatus == models.StatusActive && target.Status != models.StatusActive {
				updates["failed_login_attempts"] = 0
				updates["lock_status"] = false
			}
		}

		if err := tx.Model(&models.User{}).Where("id = ?", id).Updates(updates).Error; err != nil {
			return err
		}

		return tx.Select("id, username, email, full_name, phone_number, status, role, created_at, updated_at, last_login").
			First(&updated, id).Error
	})
	return updated, err
}

// DeleteUser permanently deletes a user account and its password reset records (super_admin only).
func DeleteUser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	callerID, _ := r.Context().Value(middleware.UserIDKey).(uint64)
	callerRole, _ := r.Context().Value(middleware.RoleKey).(string)
	if !models.IsSuperAdmin(callerRole) {
		writeError(w, http.StatusForbidden, "forbidden", "Super admin access is required.")
		return
	}

	id, err := parseIDParam(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid user id", err.Error())
		return
	}
	if callerID == id {
		writeError(w, http.StatusBadRequest, "action not allowed", "You cannot delete your own account.")
		return
	}

	db, err := database.DBConnection()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database connection failed", "Unable to reach the database right now.")
		return
	}
	defer database.DBC(db)

	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", bootstrapLockID).Error; err != nil {
			return err
		}

		var target models.User
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ? AND deleted_at IS NULL", id).
			First(&target).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return &httpCodedError{code: http.StatusNotFound, message: "user not found", details: "No account exists for this ID."}
			}
			return err
		}

		if target.Role == models.RoleSuperAdmin && target.Status == models.StatusActive {
			count, err := countActiveSuperAdmins(tx)
			if err != nil {
				return err
			}
			if count <= 1 {
				return &httpCodedError{code: http.StatusBadRequest, message: "action not allowed", details: "At least one active super admin must remain in the system."}
			}
		}

		if err := tx.Exec("DELETE FROM password_resets WHERE user_id = ?", id).Error; err != nil {
			return err
		}
		return tx.Where("id = ?", id).Delete(&models.User{}).Error
	})
	if err != nil {
		var coded *httpCodedError
		if errors.As(err, &coded) {
			writeError(w, coded.code, coded.message, coded.details)
			return
		}
		writeError(w, http.StatusInternalServerError, "deleting user failed", "Unable to delete user right now.")
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(&models.APIResponse{
		Code:    http.StatusOK,
		Message: "user deleted successfully",
		Details: id,
	})
}
