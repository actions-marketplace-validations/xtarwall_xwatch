package main

import (
	"context"
	"net/http"
)

type ctxKey string

func RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var u User
		if err := db.QueryRow("SELECT users.id, users.role FROM sessions JOIN users ON users.id = sessions.user_id WHERE token = $1", req.Header.Get("Authorization")).Scan(&u.ID, &u.Role); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), ctxKey("user"), u)))
	})
}

func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if u, _ := req.Context().Value(ctxKey("user")).(User); u.Role != "admin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, req)
	})
}
