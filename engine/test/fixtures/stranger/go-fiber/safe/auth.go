package main

import (
	"github.com/gofiber/fiber/v2"
)

func RequireAuth(c *fiber.Ctx) error {
	var u User
	if err := db.QueryRow("SELECT users.id, users.role FROM sessions JOIN users ON users.id = sessions.user_id WHERE token = $1", c.Get("Authorization")).Scan(&u.ID, &u.Role); err != nil {
		return c.SendStatus(fiber.StatusUnauthorized)
	}
	c.Locals("user", u)
	return c.Next()
}

func RequireAdmin(c *fiber.Ctx) error {
	if u, _ := c.Locals("user").(User); u.Role != "admin" {
		return c.SendStatus(fiber.StatusForbidden)
	}
	return c.Next()
}
