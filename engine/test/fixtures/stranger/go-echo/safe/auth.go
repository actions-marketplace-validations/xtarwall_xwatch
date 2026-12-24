package main

import (
	"github.com/labstack/echo/v4"
)

func RequireAuth(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		var u User
		if err := db.QueryRow("SELECT users.id, users.role FROM sessions JOIN users ON users.id = sessions.user_id WHERE token = $1", c.Request().Header.Get("Authorization")).Scan(&u.ID, &u.Role); err != nil {
			return echo.ErrUnauthorized
		}
		c.Set("user", u)
		return next(c)
	}
}

func RequireAdmin(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if u, _ := c.Get("user").(User); u.Role != "admin" {
			return echo.ErrForbidden
		}
		return next(c)
	}
}
