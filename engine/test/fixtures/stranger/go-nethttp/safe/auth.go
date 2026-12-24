package main

import (
	"net/http"
	"strings"
)

func currentUser(r *http.Request) (User, bool) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		return User{}, false
	}
	return lookupSession(tok)
}

func lookupSession(tok string) (User, bool) {
	var u User
	err := db.QueryRow("SELECT id, email, role FROM sessions JOIN users ON users.id = sessions.user_id WHERE token = $1", tok).Scan(&u.ID, &u.Email, &u.Role)
	return u, err == nil
}
