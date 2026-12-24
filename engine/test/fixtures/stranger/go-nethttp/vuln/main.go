package main

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"

	_ "github.com/lib/pq"
)

var db *sql.DB

type User struct {
	ID    int    `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

func setRole(w http.ResponseWriter, r *http.Request) {
	userID := r.FormValue("user_id")
	role := r.FormValue("role")
	db.Exec("UPDATE users SET role = $1 WHERE id = $2", role, userID)
	w.WriteHeader(http.StatusNoContent)
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	w.Write(out)
}

func preview(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	resp, err := http.Get(target)
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}

func getUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var u User
	db.QueryRow("SELECT id, email, role FROM users WHERE id = $1", id).Scan(&u.ID, &u.Email, &u.Role)
	json.NewEncoder(w).Encode(u)
}

func main() {
	db, _ = sql.Open("postgres", os.Getenv("DATABASE_URL"))
	http.HandleFunc("/admin/role", setRole)
	http.HandleFunc("/api/ping", ping)
	http.HandleFunc("/api/preview", preview)
	http.HandleFunc("GET /api/users/{id}", getUser)
	http.ListenAndServe(":8080", nil)
}
