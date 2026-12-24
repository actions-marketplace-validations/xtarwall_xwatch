package main

import (
	"database/sql"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"

	"github.com/gin-gonic/gin"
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
	r := gin.Default()
	api := r.Group("/", RequireAuth())

	api.POST("/admin/role", RequireAdmin(), func(c *gin.Context) {
		db.Exec("UPDATE users SET role = $1 WHERE id = $2", c.PostForm("role"), c.PostForm("user_id"))
		c.Status(http.StatusNoContent)
	})

	api.GET("/api/ping", func(c *gin.Context) {
		out, _ := exec.Command("ping", "-c", "1", c.Query("host")).Output()
		c.String(http.StatusOK, string(out))
	})

	api.GET("/api/preview", func(c *gin.Context) {
		u, err := url.Parse(c.Query("url"))
		if err != nil || !allowedHosts[u.Hostname()] {
			c.Status(http.StatusBadRequest)
			return
		}
		resp, err := http.Get(u.String())
		if err != nil {
			c.Status(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		c.String(http.StatusOK, string(body))
	})

	api.GET("/api/users/:id", func(c *gin.Context) {
		var u User
		err := db.QueryRow("SELECT id, email, role FROM users WHERE id = $1 AND owner_id = $2", c.Param("id"), c.GetInt("userID")).Scan(&u.ID, &u.Email, &u.Role)
		if err != nil {
			c.Status(http.StatusNotFound)
			return
		}
		c.JSON(http.StatusOK, u)
	})

	r.Run(":8080")
}
