package passwordreset

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/mail"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/sangeeth200494/JWT-AUTH_Golang/database"
	"github.com/sangeeth200494/JWT-AUTH_Golang/helpers"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
	"gorm.io/gorm"
)

const (
	codeTTL           = 10 * time.Minute
	resetTokenTTL     = 15 * time.Minute
	maxVerifyAttempts = 5
	maxSendsPerWindow = 3
	sendWindow        = 15 * time.Minute
	resendCooldown    = 60 * time.Second
	genericNotFound   = "We couldn't find an account with that email."
	codeSentMessage   = "We sent a 6-digit code. It expires in 10 minutes."
)

type resetRecord struct {
	ID             uint64 `gorm:"primaryKey"`
	UserID         uint64 `gorm:"not null;index"`
	Email          string `gorm:"size:255;not null;index"`
	CodeHash       string `gorm:"not null"`
	ResetTokenHash string
	ExpiresAt      time.Time `gorm:"not null"`
	VerifiedAt     *time.Time
	Attempts       int  `gorm:"default:0"`
	Consumed       bool `gorm:"default:false"`
	CreatedAt      time.Time
}

func (resetRecord) TableName() string { return "password_resets" }

type apiResponse struct {
	Code              int    `json:"code"`
	Message           string `json:"message"`
	Details           string `json:"details,omitempty"`
	MaskedEmail       string `json:"masked_email,omitempty"`
	ExpiresInSeconds  int    `json:"expires_in_seconds,omitempty"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
	AttemptsRemaining int    `json:"attempts_remaining,omitempty"`
	ResetToken        string `json:"reset_token,omitempty"`
	Delivery          string `json:"delivery,omitempty"`
}

type emailRequest struct {
	Email string `json:"email"`
}

type verifyRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

type resetRequest struct {
	ResetToken      string `json:"reset_token"`
	Password        string `json:"password"`
	ConfirmPassword string `json:"confirm_password"`
}

func RequestCode(w http.ResponseWriter, r *http.Request) {
	var body emailRequest
	if err := decode(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Enter a valid email address."})
		return
	}
	email, err := normalizeEmail(body.Email)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Enter a valid email address."})
		return
	}

	db, err := database.DBConnection()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't start a password reset right now. Try again shortly."})
		return
	}
	defer database.DBC(db)
	if err := ensureSchema(db); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't start a password reset right now. Try again shortly."})
		return
	}

	var user models.User
	result := db.Where("LOWER(email) = ? AND deleted_at IS NULL", email).First(&user)
	if result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			writeJSON(w, http.StatusNotFound, apiResponse{Code: 404, Message: genericNotFound})
			return
		}
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't look up that account. Try again shortly."})
		return
	}

	var latest resetRecord
	recent := db.Where("user_id = ? AND consumed = ?", user.ID, false).Order("id desc").First(&latest)
	if recent.Error == nil {
		wait := resendCooldown - time.Since(latest.CreatedAt)
		if wait > 0 {
			writeJSON(w, http.StatusTooManyRequests, apiResponse{
				Code:              429,
				Message:           "A code was just sent. You can request another in a moment.",
				RetryAfterSeconds: int(wait.Seconds()) + 1,
				MaskedEmail:       maskEmail(email),
			})
			return
		}
	}

	var sent int64
	windowStart := time.Now().Add(-sendWindow)
	db.Model(&resetRecord{}).Where("user_id = ? AND created_at > ?", user.ID, windowStart).Count(&sent)
	if sent >= maxSendsPerWindow {
		writeJSON(w, http.StatusTooManyRequests, apiResponse{
			Code:              429,
			Message:           "Too many codes were requested. Wait 15 minutes, then try again.",
			RetryAfterSeconds: int(sendWindow.Seconds()),
		})
		return
	}

	code, err := newCode()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't create a reset code. Try again."})
		return
	}

	db.Model(&resetRecord{}).Where("user_id = ? AND consumed = ?", user.ID, false).Update("consumed", true)

	record := resetRecord{
		UserID:    user.ID,
		Email:     email,
		CodeHash:  hashSecret(code),
		ExpiresAt: time.Now().Add(codeTTL),
		CreatedAt: time.Now(),
	}
	if err := db.Create(&record).Error; err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't create a reset code. Try again."})
		return
	}

	delivery, err := sendResetCode(email, user.Username, code)
	if err != nil {
		db.Model(&record).Update("consumed", true)
		log.Printf("password reset email failed for user %d: %v", user.ID, err)
		writeJSON(w, http.StatusBadGateway, apiResponse{Code: 502, Message: "We couldn't send the code. Try again in a moment."})
		return
	}

	writeJSON(w, http.StatusOK, apiResponse{
		Code:             200,
		Message:          codeSentMessage,
		MaskedEmail:      maskEmail(email),
		ExpiresInSeconds: int(codeTTL.Seconds()),
		Delivery:         delivery,
	})
}

func VerifyCode(w http.ResponseWriter, r *http.Request) {
	var body verifyRequest
	if err := decode(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Enter the 6-digit code from your email."})
		return
	}
	email, err := normalizeEmail(body.Email)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Enter the email you used to request the code."})
		return
	}
	code := strings.TrimSpace(body.Code)
	if len(code) != 6 || !digitsOnly(code) {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Enter the 6-digit code from your email."})
		return
	}

	db, err := database.DBConnection()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't verify that code. Try again."})
		return
	}
	defer database.DBC(db)
	if err := ensureSchema(db); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't verify that code. Try again."})
		return
	}

	var record resetRecord
	err = db.Where("email = ? AND consumed = ? AND verified_at IS NULL", email, false).Order("id desc").First(&record).Error
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "That code is incorrect or no longer valid. Request a new one."})
		return
	}
	if time.Now().After(record.ExpiresAt) {
		db.Model(&record).Update("consumed", true)
		writeJSON(w, http.StatusGone, apiResponse{Code: 410, Message: "This code has expired. Request a new one."})
		return
	}
	if record.Attempts >= maxVerifyAttempts {
		db.Model(&record).Update("consumed", true)
		writeJSON(w, http.StatusTooManyRequests, apiResponse{Code: 429, Message: "Too many incorrect codes. Request a new one."})
		return
	}

	if !hashesEqual(record.CodeHash, hashSecret(code)) {
		record.Attempts++
		db.Model(&record).Update("attempts", record.Attempts)
		remaining := maxVerifyAttempts - record.Attempts
		if remaining <= 0 {
			db.Model(&record).Update("consumed", true)
			writeJSON(w, http.StatusTooManyRequests, apiResponse{Code: 429, Message: "Too many incorrect codes. Request a new one.", AttemptsRemaining: 0})
			return
		}
		writeJSON(w, http.StatusUnauthorized, apiResponse{
			Code:              401,
			Message:           "That code is incorrect. Check the email and try again.",
			AttemptsRemaining: remaining,
		})
		return
	}

	token, err := newToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't continue the reset. Request a new code."})
		return
	}
	now := time.Now()
	err = db.Model(&record).Updates(map[string]interface{}{
		"reset_token_hash": hashSecret(token),
		"verified_at":      now,
		"expires_at":       now.Add(resetTokenTTL),
	}).Error
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't continue the reset. Request a new code."})
		return
	}

	writeJSON(w, http.StatusOK, apiResponse{
		Code:             200,
		Message:          "Code verified. Choose a new password.",
		ResetToken:       token,
		ExpiresInSeconds: int(resetTokenTTL.Seconds()),
	})
}

func ResetPassword(w http.ResponseWriter, r *http.Request) {
	var body resetRequest
	if err := decode(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Enter a new password."})
		return
	}
	token := strings.TrimSpace(body.ResetToken)
	if token == "" {
		writeJSON(w, http.StatusUnauthorized, apiResponse{Code: 401, Message: "Verify the email code before choosing a new password."})
		return
	}
	if body.Password != body.ConfirmPassword {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Those passwords don't match."})
		return
	}
	if msg := passwordProblem(body.Password); msg != "" {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: msg})
		return
	}

	db, err := database.DBConnection()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't update the password. Try again."})
		return
	}
	defer database.DBC(db)
	if err := ensureSchema(db); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't update the password. Try again."})
		return
	}

	var record resetRecord
	err = db.Where("reset_token_hash = ? AND consumed = ? AND verified_at IS NOT NULL", hashSecret(token), false).First(&record).Error
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiResponse{Code: 401, Message: "This reset session is no longer valid. Start again."})
		return
	}
	if time.Now().After(record.ExpiresAt) {
		db.Model(&record).Update("consumed", true)
		writeJSON(w, http.StatusGone, apiResponse{Code: 410, Message: "This reset session expired. Request a new code."})
		return
	}

	var user models.User
	if err := db.First(&user, record.UserID).Error; err != nil {
		writeJSON(w, http.StatusNotFound, apiResponse{Code: 404, Message: genericNotFound})
		return
	}
	if helpers.ValidatePasswords(body.Password, user.Password) == nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Choose a password you have not used on this account."})
		return
	}
	if strings.EqualFold(body.Password, user.Email) || strings.EqualFold(body.Password, user.Username) {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Don't use your email or username as the password."})
		return
	}

	hashed, err := helpers.HashPassword(body.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't update the password. Try again."})
		return
	}

	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&models.User{}).Where("id = ?", user.ID).Updates(map[string]interface{}{
			"password":              hashed,
			"updated_at":            time.Now(),
			"failed_login_attempts": 0,
			"lock_status":           false,
		}).Error; err != nil {
			return err
		}
		return tx.Model(&resetRecord{}).Where("user_id = ? AND consumed = ?", user.ID, false).Update("consumed", true).Error
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "We couldn't update the password. Try again."})
		return
	}

	writeJSON(w, http.StatusOK, apiResponse{Code: 200, Message: "Your password has been updated. Sign in with the new password."})
}

func ensureSchema(db *gorm.DB) error {
	return db.Exec(`CREATE TABLE IF NOT EXISTS password_resets (
		id BIGSERIAL PRIMARY KEY,
		user_id BIGINT NOT NULL,
		email VARCHAR(255) NOT NULL,
		code_hash TEXT NOT NULL,
		reset_token_hash TEXT,
		expires_at TIMESTAMP NOT NULL,
		verified_at TIMESTAMP NULL,
		attempts INTEGER DEFAULT 0,
		consumed BOOLEAN DEFAULT FALSE,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	)`).Error
}

func decode(w http.ResponseWriter, r *http.Request, dest interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dest); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("extra json")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload apiResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func normalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	addr, err := mail.ParseAddress(email)
	if err != nil || !strings.Contains(addr.Address, "@") {
		return "", fmt.Errorf("invalid email")
	}
	return addr.Address, nil
}

func passwordProblem(password string) string {
	if len(password) < 8 {
		return "Use at least 8 characters."
	}
	if len(password) > 72 {
		return "Use 72 characters or fewer."
	}
	var letter, number bool
	for _, r := range password {
		if unicode.IsLetter(r) {
			letter = true
		}
		if unicode.IsNumber(r) {
			number = true
		}
	}
	if !letter || !number {
		return "Use at least one letter and one number."
	}
	return ""
}

func digitsOnly(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func newCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func newToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func hashSecret(value string) string {
	pepper := os.Getenv("JWT_SECRET")
	sum := sha256.Sum256([]byte(pepper + ":" + value))
	return hex.EncodeToString(sum[:])
}

func hashesEqual(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func maskEmail(email string) string {
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" {
		return "your email"
	}
	local := parts[0]
	if len(local) <= 1 {
		return local + "•••@" + parts[1]
	}
	return local[:1] + "•••@" + parts[1]
}
