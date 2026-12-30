package models

import (
	"fmt"
	"strings"
	"time"
)

const (
	RoleUser       = "user"
	RoleManager    = "manager"
	RoleSuperAdmin = "super_admin"

	StatusActive   = "active"
	StatusDeactive = "deactive"
)

type User struct {
	ID                  uint64     `json:"id" gorm:"primaryKey"`
	Username            string     `json:"username" gorm:"unique;not null"`
	Email               string     `json:"email" gorm:"unique;not null"`
	Password            string     `json:"Password" gorm:"not null"`
	FullName            string     `json:"full_name"`
	PhoneNumber         string     `json:"phone_number"`
	ProfilePictureURL   string     `json:"profile_picture_url"`
	CreatedAt           time.Time  `json:"created_at" gorm:"default:CURRENT_TIMESTAMP"`
	UpdatedAt           time.Time  `json:"updated_at" gorm:"default:CURRENT_TIMESTAMP"`
	LastLogin           time.Time  `json:"last_login"`
	Status              string     `json:"status" gorm:"default:'active'"`
	Role                string     `json:"role" gorm:"default:'user'"`
	TwoFactorEnabled    bool       `json:"two_factor_enabled" gorm:"default:false"`
	FailedLoginAttempts int        `json:"failed_login_attempts" gorm:"default:0"`
	LockStatus          bool       `json:"lock_status" gorm:"default:false"`
	TokensValidAfter    *time.Time `json:"-"`
	DeletedAt           *time.Time `json:"deleted_at"`
}

// PublicUser is the safe user representation returned by API endpoints.
type PublicUser struct {
	ID          uint64    `json:"id"`
	Username    string    `json:"username"`
	Email       string    `json:"email"`
	FullName    string    `json:"full_name"`
	PhoneNumber string    `json:"phone_number"`
	Status      string    `json:"status"`
	Role        string    `json:"role"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	LastLogin   time.Time `json:"last_login"`
}

func ToPublicUser(u User) PublicUser {
	return PublicUser{
		ID:          u.ID,
		Username:    u.Username,
		Email:       u.Email,
		FullName:    u.FullName,
		PhoneNumber: u.PhoneNumber,
		Status:      u.Status,
		Role:        u.Role,
		CreatedAt:   u.CreatedAt,
		UpdatedAt:   u.UpdatedAt,
		LastLogin:   u.LastLogin,
	}
}

// NormalizeRole maps accepted role inputs to canonical values:
// "user", "manager", or "super_admin".
func NormalizeRole(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case RoleUser:
		return RoleUser, true
	case RoleManager:
		return RoleManager, true
	case RoleSuperAdmin, "super admin", "super-admin":
		return RoleSuperAdmin, true
	default:
		return "", false
	}
}

// NormalizeStatus maps accepted status inputs to canonical values:
// "active" or "deactive".
func NormalizeStatus(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case StatusActive:
		return StatusActive, true
	case StatusDeactive:
		return StatusDeactive, true
	default:
		return "", false
	}
}

func IsSuperAdmin(role string) bool {
	return role == RoleSuperAdmin
}

type APIResponse struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Details interface{} `json:"details"`
}

func (e *APIResponse) Error() string {
	return fmt.Sprintf("Error%d:%s", e.Code, e.Message)
}
