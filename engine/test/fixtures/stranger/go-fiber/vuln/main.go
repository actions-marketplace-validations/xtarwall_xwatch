package main

import (
	"database/sql"
	"io"
	"net/http"
	"os"
	"os/exec"

	"github.com/gofiber/fiber/v2"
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
	app := fiber.New()

	app.Post("/admin/role", func(c *fiber.Ctx) error {
		db.Exec("UPDATE users SET role = $1 WHERE id = $2", c.FormValue("role"), c.FormValue("user_id"))
		return c.SendStatus(fiber.StatusNoContent)
	})

	app.Get("/api/ping", func(c *fiber.Ctx) error {
		host := c.Query("host")
		out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
		return c.Send(out)
	})

	app.Get("/api/preview", func(c *fiber.Ctx) error {
		resp, err := http.Get(c.Query("url"))
		if err != nil {
			return c.SendStatus(fiber.StatusBadGateway)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return c.Send(body)
	})

	app.Get("/api/users/:id", func(c *fiber.Ctx) error {
		var u User
		db.QueryRow("SELECT id, email, role FROM users WHERE id = $1", c.Params("id")).Scan(&u.ID, &u.Email, &u.Role)
		return c.JSON(u)
	})

	app.Listen(":8080")
}
