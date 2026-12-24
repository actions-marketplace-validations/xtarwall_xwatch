package main

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"

	"github.com/go-chi/chi/v5"
	_ "github.com/lib/pq"
)

var db *sql.DB

var allowedHosts = map[string]bool{"api.example.com": true, "cdn.example.com": true}

type User struct {
	ID    int    `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

func main() {
	db, _ = sql.Open("postgres", os.Getenv("DATABASE_URL"))
	r := chi.NewRouter()
	r.Use(RequireAuth)

	r.With(RequireAdmin).Post("/admin/role", func(w http.ResponseWriter, req *http.Request) {
		db.Exec("UPDATE users SET role = $1 WHERE id = $2", req.FormValue("role"), req.FormValue("user_id"))
		w.WriteHeader(http.StatusNoContent)
	})

	r.Get("/api/ping", func(w http.ResponseWriter, req *http.Request) {
		out, _ := exec.Command("ping", "-c", "1", req.URL.Query().Get("host")).Output()
		w.Write(out)
	})

	r.Get("/api/preview", func(w http.ResponseWriter, req *http.Request) {
		u, err := url.Parse(req.URL.Query().Get("url"))
		if err != nil || !allowedHosts[u.Hostname()] {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp, err := http.Get(u.String())
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		io.Copy(w, resp.Body)
	})

	r.Get("/api/users/{id}", func(w http.ResponseWriter, req *http.Request) {
		me, _ := req.Context().Value(ctxKey("user")).(User)
		var u User
		if err := db.QueryRow("SELECT id, email, role FROM users WHERE id = $1 AND owner_id = $2", chi.URLParam(req, "id"), me.ID).Scan(&u.ID, &u.Email, &u.Role); err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(u)
	})

	http.ListenAndServe(":8080", r)
}
