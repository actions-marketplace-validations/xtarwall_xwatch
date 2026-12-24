package main

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"

	"github.com/go-chi/chi/v5"
	_ "github.com/lib/pq"
)

var db *sql.DB

type User struct {
	ID    int    `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

func main() {
	db, _ = sql.Open("postgres", os.Getenv("DATABASE_URL"))
	r := chi.NewRouter()

	r.Post("/admin/role", func(w http.ResponseWriter, req *http.Request) {
		db.Exec("UPDATE users SET role = $1 WHERE id = $2", req.FormValue("role"), req.FormValue("user_id"))
		w.WriteHeader(http.StatusNoContent)
	})

	r.Get("/api/ping", func(w http.ResponseWriter, req *http.Request) {
		host := req.URL.Query().Get("host")
		out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
		w.Write(out)
	})

	r.Get("/api/preview", func(w http.ResponseWriter, req *http.Request) {
		resp, err := http.Get(req.URL.Query().Get("url"))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		io.Copy(w, resp.Body)
	})

	r.Get("/api/users/{id}", func(w http.ResponseWriter, req *http.Request) {
		var u User
		db.QueryRow("SELECT id, email, role FROM users WHERE id = $1", chi.URLParam(req, "id")).Scan(&u.ID, &u.Email, &u.Role)
		json.NewEncoder(w).Encode(u)
	})

	http.ListenAndServe(":8080", r)
}
