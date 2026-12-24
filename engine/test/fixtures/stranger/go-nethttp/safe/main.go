package main

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"

	_ "github.com/lib/pq"
)

var db *sql.DB

var allowedHosts = map[string]bool{"api.example.com": true, "cdn.example.com": true}

type User struct {
	ID    int    `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

func setRole(w http.ResponseWriter, r *http.Request) {
	user, ok := currentUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if user.Role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	db.Exec("UPDATE users SET role = $1 WHERE id = $2", r.FormValue("role"), r.FormValue("user_id"))
	w.WriteHeader(http.StatusNoContent)
}

func ping(w http.ResponseWriter, r *http.Request) {
	if _, ok := currentUser(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("ping", "-c", "1", host).Output()
	w.Write(out)
}

func preview(w http.ResponseWriter, r *http.Request) {
	if _, ok := currentUser(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	target := r.URL.Query().Get("url")
	u, err := url.Parse(target)
	if err != nil || !allowedHosts[u.Hostname()] {
		http.Error(w, "host not allowed", http.StatusBadRequest)
		return
	}
	resp, err := http.Get(u.String())
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}

func getUser(w http.ResponseWriter, r *http.Request) {
	user, ok := currentUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var u User
	err := db.QueryRow("SELECT id, email, role FROM users WHERE id = $1 AND owner_id = $2", r.PathValue("id"), user.ID).Scan(&u.ID, &u.Email, &u.Role)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	json.NewEncoder(w).Encode(u)
}

func main() {
	db, _ = sql.Open("postgres", os.Getenv("DATABASE_URL"))
	http.HandleFunc("POST /admin/role", setRole)
	http.HandleFunc("GET /api/ping", ping)
	http.HandleFunc("GET /api/preview", preview)
	http.HandleFunc("GET /api/users/{id}", getUser)
	http.ListenAndServe(":8080", nil)
}
