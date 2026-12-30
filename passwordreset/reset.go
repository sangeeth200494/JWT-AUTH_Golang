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
	"gorm.io/gorm/clause"
)

const (
	codeTTL           = 10 * time.Minute
	resetTokenTTL     = 15 * time.Minute
	maxVerifyAttempts = 5
	maxSendsPerWindow = 3
	sendWindow        = 15 * time.Minute
	resendCooldown    = 60 * time.Second
	genericNotFound   = "We couldn't find an account with that email."
	codeSentMessage   = "Verification code sent. It expires in 10 minutes."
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
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to start a password reset right now. Try again shortly."})
		return
	}
	defer database.DBC(db)
	if err := ensureSchema(db); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to start a password reset right now. Try again shortly."})
		return
	}

	var user models.User
	result := db.Where("LOWER(email) = ? AND deleted_at IS NULL", email).First(&user)
	if result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			writeJSON(w, http.StatusNotFound, apiResponse{Code: 404, Message: genericNotFound})
			return
		}
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to look up that account. Try again shortly."})
		return
	}

	// Serialize reset requests per user: without this, parallel requests
	// all pass the cooldown/count checks and send many codes at once.
	sqlDB, err := db.DB()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to start a password reset right now. Try again shortly."})
		return
	}
	lockConn, err := sqlDB.Conn(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to start a password reset right now. Try again shortly."})
		return
	}
	defer lockConn.Close()
	if _, err := lockConn.ExecContext(r.Context(), "SELECT pg_advisory_lock($1)", int64(user.ID)); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to start a password reset right now. Try again shortly."})
		return
	}
	defer lockConn.ExecContext(r.Context(), "SELECT pg_advisory_unlock($1)", int64(user.ID))

	now := time.Now().UTC()

	var latest resetRecord
	recent := db.Where("user_id = ? AND consumed = ?", user.ID, false).Order("id desc").First(&latest)
	if recent.Error == nil {
		wait := resendCooldown - now.Sub(latest.CreatedAt.UTC())
		if wait > 0 {
			secs := int(wait.Seconds()) + 1
			writeJSON(w, http.StatusTooManyRequests, apiResponse{
				Code:              429,
				Message:           fmt.Sprintf("A code was just sent. Try again in %ds.", secs),
				RetryAfterSeconds: secs,
				MaskedEmail:       maskEmail(email),
			})
			return
		}
	}

	var sent int64
	windowStart := now.Add(-sendWindow)
	if err := db.Model(&resetRecord{}).Where("user_id = ? AND created_at > ?", user.ID, windowStart).Count(&sent).Error; err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to check reset limits right now. Try again shortly."})
		return
	}
	if sent >= maxSendsPerWindow {
		writeJSON(w, http.StatusTooManyRequests, apiResponse{
			Code:              429,
			Message:           "Too many codes requested. Wait 15 minutes and try again.",
			RetryAfterSeconds: int(sendWindow.Seconds()),
		})
		return
	}

	code, err := newCode()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to generate a reset code. Try again."})
		return
	}

	record := resetRecord{
		UserID:    user.ID,
		Email:     email,
		CodeHash:  hashSecret(code),
		ExpiresAt: now.Add(codeTTL),
		CreatedAt: now,
	}

	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&resetRecord{}).Where("user_id = ? AND consumed = ?", user.ID, false).Update("consumed", true).Error; err != nil {
			return err
		}
		return tx.Create(&record).Error
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to create a reset code. Try again."})
		return
	}

	delivery, err := sendResetCode(email, user.Username, code)
	if err != nil {
		db.Model(&record).Update("consumed", true)
		log.Printf("password reset email failed for user %d: %v", user.ID, err)
		writeJSON(w, http.StatusBadGateway, apiResponse{Code: 502, Message: "Unable to deliver the verification code. Check mail settings and try again."})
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
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Enter the 6-digit code sent to your email."})
		return
	}
	email, err := normalizeEmail(body.Email)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Enter the email address used to request the code."})
		return
	}
	code := strings.TrimSpace(body.Code)
	if len(code) != 6 || !digitsOnly(code) {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Enter a valid 6-digit verification code."})
		return
	}

	db, err := database.DBConnection()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to verify that code. Try again."})
		return
	}
	defer database.DBC(db)
	if err := ensureSchema(db); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to verify that code. Try again."})
		return
	}

	now := time.Now().UTC()
	var status int
	var resp apiResponse

	txErr := db.Transaction(func(tx *gorm.DB) error {
		var record resetRecord
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("LOWER(email) = ? AND consumed = ? AND verified_at IS NULL", email, false).
			Order("id desc").
			First(&record).Error
		if err != nil {
			status = http.StatusBadRequest
			resp = apiResponse{Code: 400, Message: "That code is incorrect or no longer valid. Request a new one."}
			return nil
		}
		if now.After(record.ExpiresAt.UTC()) {
			if err := tx.Model(&record).Update("consumed", true).Error; err != nil {
				return err
			}
			status = http.StatusGone
			resp = apiResponse{Code: 410, Message: "This code has expired. Request a new one."}
			return nil
		}
		if record.Attempts >= maxVerifyAttempts {
			if err := tx.Model(&record).Update("consumed", true).Error; err != nil {
				return err
			}
			status = http.StatusTooManyRequests
			resp = apiResponse{Code: 429, Message: "Too many incorrect attempts. Request a new code.", AttemptsRemaining: 0}
			return nil
		}

		if !hashesEqual(record.CodeHash, hashSecret(code)) {
			record.Attempts++
			updates := map[string]interface{}{"attempts": record.Attempts}
			remaining := maxVerifyAttempts - record.Attempts
			if remaining <= 0 {
				updates["consumed"] = true
			}
			if err := tx.Model(&record).Updates(updates).Error; err != nil {
				return err
			}
			if remaining <= 0 {
				status = http.StatusTooManyRequests
				resp = apiResponse{Code: 429, Message: "Too many incorrect attempts. Request a new code.", AttemptsRemaining: 0}
				return nil
			}
			status = http.StatusUnauthorized
			resp = apiResponse{
				Code:              401,
				Message:           "Incorrect verification code. Please check and try again.",
				AttemptsRemaining: remaining,
			}
			return nil
		}

		token, err := newToken()
		if err != nil {
			return err
		}
		err = tx.Model(&record).Updates(map[string]interface{}{
			"reset_token_hash": hashSecret(token),
			"verified_at":      now,
			"expires_at":       now.Add(resetTokenTTL),
		}).Error
		if err != nil {
			return err
		}

		status = http.StatusOK
		resp = apiResponse{
			Code:             200,
			Message:          "Code verified. Choose a new password.",
			ResetToken:       token,
			ExpiresInSeconds: int(resetTokenTTL.Seconds()),
		}
		return nil
	})
	if txErr != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to verify that code. Try again."})
		return
	}

	writeJSON(w, status, resp)
}

func ResetPassword(w http.ResponseWriter, r *http.Request) {
	var body resetRequest
	if err := decode(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Enter a new password."})
		return
	}
	token := strings.TrimSpace(body.ResetToken)
	if len(token) < 32 {
		writeJSON(w, http.StatusUnauthorized, apiResponse{Code: 401, Message: "Verify your email code before choosing a new password."})
		return
	}
	if body.Password != body.ConfirmPassword {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Passwords do not match."})
		return
	}
	if msg := passwordProblem(body.Password); msg != "" {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: msg})
		return
	}

	db, err := database.DBConnection()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to update the password. Try again."})
		return
	}
	defer database.DBC(db)
	if err := ensureSchema(db); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to update the password. Try again."})
		return
	}

	now := time.Now().UTC()

	var record resetRecord
	err = db.Where("reset_token_hash = ? AND consumed = ? AND verified_at IS NOT NULL", hashSecret(token), false).First(&record).Error
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiResponse{Code: 401, Message: "This reset session is no longer valid. Please start again."})
		return
	}
	if now.After(record.ExpiresAt.UTC()) {
		db.Model(&record).Update("consumed", true)
		writeJSON(w, http.StatusGone, apiResponse{Code: 410, Message: "This reset session has expired. Request a new code."})
		return
	}

	var user models.User
	if err := db.Where("id = ? AND deleted_at IS NULL", record.UserID).First(&user).Error; err != nil {
		writeJSON(w, http.StatusNotFound, apiResponse{Code: 404, Message: genericNotFound})
		return
	}
	if helpers.ValidatePasswords(body.Password, user.Password) == nil {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Choose a password you have not used on this account."})
		return
	}
	if strings.EqualFold(body.Password, user.Email) || strings.EqualFold(body.Password, user.Username) {
		writeJSON(w, http.StatusBadRequest, apiResponse{Code: 400, Message: "Do not use your email or username as your password."})
		return
	}

	hashed, err := helpers.HashPassword(body.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to update the password. Try again."})
		return
	}

	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&models.User{}).Where("id = ?", user.ID).Updates(map[string]interface{}{
			"password":              hashed,
			"updated_at":            now,
			"failed_login_attempts": 0,
			"lock_status":           false,
			"tokens_valid_after":    now,
		}).Error; err != nil {
			return err
		}
		return tx.Model(&resetRecord{}).Where("user_id = ? AND consumed = ?", user.ID, false).Update("consumed", true).Error
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiResponse{Code: 500, Message: "Unable to update the password. Try again."})
		return
	}

	// Clear any existing login session cookie after password change
	http.SetCookie(w, &http.Cookie{
		Name:     "jwt_token",
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})

	writeJSON(w, http.StatusOK, apiResponse{Code: 200, Message: "Password updated. Sign in with your new password."})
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
	);
	CREATE INDEX IF NOT EXISTS idx_password_resets_email_consumed ON password_resets (email, consumed);
	CREATE INDEX IF NOT EXISTS idx_password_resets_token_hash ON password_resets (reset_token_hash);`).Error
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
	if email == "" || strings.ContainsAny(email, "\r\n ") {
		return "", fmt.Errorf("invalid email")
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || !strings.Contains(addr.Address, "@") || addr.Address != email {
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
