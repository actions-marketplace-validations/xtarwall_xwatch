package main

import (
	"database/sql"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"

	"github.com/gofiber/fiber/v2"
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
	app := fiber.New()
	app.Use(RequireAuth)

	app.Post("/admin/role", RequireAdmin, func(c *fiber.Ctx) error {
		db.Exec("UPDATE users SET role = $1 WHERE id = $2", c.FormValue("role"), c.FormValue("user_id"))
		return c.SendStatus(fiber.StatusNoContent)
	})

	app.Get("/api/ping", func(c *fiber.Ctx) error {
		out, _ := exec.Command("ping", "-c", "1", c.Query("host")).Output()
		return c.Send(out)
	})

	app.Get("/api/preview", func(c *fiber.Ctx) error {
		u, err := url.Parse(c.Query("url"))
		if err != nil || !allowedHosts[u.Hostname()] {
			return c.SendStatus(fiber.StatusBadRequest)
		}
		resp, err := http.Get(u.String())
		if err != nil {
			return c.SendStatus(fiber.StatusBadGateway)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return c.Send(body)
	})

	app.Get("/api/users/:id", func(c *fiber.Ctx) error {
		me, _ := c.Locals("user").(User)
		var u User
		if err := db.QueryRow("SELECT id, email, role FROM users WHERE id = $1 AND owner_id = $2", c.Params("id"), me.ID).Scan(&u.ID, &u.Email, &u.Role); err != nil {
			return c.SendStatus(fiber.StatusNotFound)
		}
		return c.JSON(u)
	})

	app.Listen(":8080")
}
