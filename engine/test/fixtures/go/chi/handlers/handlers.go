package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/jwtauth/v5"
	"github.com/go-playground/validator/v10"
)

var db *sql.DB
var validate = validator.New()

type ctxKey string

const userKey ctxKey = "uid"

type ProfileInput struct {
	Email string `json:"email" validate:"required,email"`
}

func Home(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("hello"))
}

func Summarize(w http.ResponseWriter, r *http.Request) {
	client := anthropic.NewClient()
	msg, _ := client.Messages.New(r.Context(), anthropic.MessageNewParams{MaxTokens: 256})
	json.NewEncoder(w).Encode(msg)
}

func Chat(w http.ResponseWriter, r *http.Request) {
	client := anthropic.NewClient()
	msg, _ := client.Messages.New(r.Context(), anthropic.MessageNewParams{MaxTokens: 1024})
	json.NewEncoder(w).Encode(msg)
}

func GetInvoice(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "invoiceID")
	var total int64
	db.QueryRow("SELECT total FROM invoices WHERE id = $1", id).Scan(&total)
	json.NewEncoder(w).Encode(total)
}

func GetMyInvoice(w http.ResponseWriter, r *http.Request) {
	_, claims, _ := jwtauth.FromContext(r.Context())
	id := chi.URLParam(r, "invoiceID")
	var total int64
	db.QueryRow("SELECT total FROM invoices WHERE id = $1 AND owner_id = $2", id, claims["sub"]).Scan(&total)
	json.NewEncoder(w).Encode(total)
}

func UpdateProfile(w http.ResponseWriter, r *http.Request) {
	var in ProfileInput
	json.NewDecoder(r.Body).Decode(&in)
	if err := validate.Struct(in); err != nil {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}
	uid := r.Context().Value(userKey).(string)
	db.Exec("UPDATE profiles SET email = $1 WHERE user_id = $2", in.Email, uid)
}

func DeleteUser(w http.ResponseWriter, r *http.Request) {
	db.Exec("DELETE FROM users WHERE id = $1", chi.URLParam(r, "userID"))
	w.WriteHeader(http.StatusNoContent)
}

func GetCustomer(w http.ResponseWriter, r *http.Request) {
	var name, email string
	db.QueryRow("SELECT name, email FROM customers WHERE id = $1", chi.URLParam(r, "id")).Scan(&name, &email)
	json.NewEncoder(w).Encode(map[string]string{"name": name, "email": email})
}
