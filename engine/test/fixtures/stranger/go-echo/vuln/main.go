package main

import (
	"database/sql"
	"io"
	"net/http"
	"os"
	"os/exec"

	"github.com/labstack/echo/v4"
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
	e := echo.New()

	e.POST("/admin/role", func(c echo.Context) error {
		db.Exec("UPDATE users SET role = $1 WHERE id = $2", c.FormValue("role"), c.FormValue("user_id"))
		return c.NoContent(http.StatusNoContent)
	})

	e.GET("/api/ping", func(c echo.Context) error {
		host := c.QueryParam("host")
		out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
		return c.String(http.StatusOK, string(out))
	})

	e.GET("/api/preview", func(c echo.Context) error {
		resp, err := http.Get(c.QueryParam("url"))
		if err != nil {
			return c.NoContent(http.StatusBadGateway)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return c.String(http.StatusOK, string(body))
	})

	e.GET("/api/users/:id", func(c echo.Context) error {
		var u User
		db.QueryRow("SELECT id, email, role FROM users WHERE id = $1", c.Param("id")).Scan(&u.ID, &u.Email, &u.Role)
		return c.JSON(http.StatusOK, u)
	})

	e.Logger.Fatal(e.Start(":8080"))
}
