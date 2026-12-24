package main

import (
	"database/sql"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"

	"github.com/labstack/echo/v4"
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
	e := echo.New()
	api := e.Group("", RequireAuth)

	api.POST("/admin/role", func(c echo.Context) error {
		db.Exec("UPDATE users SET role = $1 WHERE id = $2", c.FormValue("role"), c.FormValue("user_id"))
		return c.NoContent(http.StatusNoContent)
	}, RequireAdmin)

	api.GET("/api/ping", func(c echo.Context) error {
		out, _ := exec.Command("ping", "-c", "1", c.QueryParam("host")).Output()
		return c.String(http.StatusOK, string(out))
	})

	api.GET("/api/preview", func(c echo.Context) error {
		u, err := url.Parse(c.QueryParam("url"))
		if err != nil || !allowedHosts[u.Hostname()] {
			return c.NoContent(http.StatusBadRequest)
		}
		resp, err := http.Get(u.String())
		if err != nil {
			return c.NoContent(http.StatusBadGateway)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return c.String(http.StatusOK, string(body))
	})

	api.GET("/api/users/:id", func(c echo.Context) error {
		me, _ := c.Get("user").(User)
		var u User
		if err := db.QueryRow("SELECT id, email, role FROM users WHERE id = $1 AND owner_id = $2", c.Param("id"), me.ID).Scan(&u.ID, &u.Email, &u.Role); err != nil {
			return c.NoContent(http.StatusNotFound)
		}
		return c.JSON(http.StatusOK, u)
	})

	e.Logger.Fatal(e.Start(":8080"))
}
