package main

import (
	"database/sql"
	"io"
	"net/http"
	"os"
	"os/exec"

	"github.com/gin-gonic/gin"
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
	r := gin.Default()

	r.POST("/admin/role", func(c *gin.Context) {
		db.Exec("UPDATE users SET role = $1 WHERE id = $2", c.PostForm("role"), c.PostForm("user_id"))
		c.Status(http.StatusNoContent)
	})

	r.GET("/api/ping", func(c *gin.Context) {
		host := c.Query("host")
		out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
		c.String(http.StatusOK, string(out))
	})

	r.GET("/api/preview", func(c *gin.Context) {
		resp, err := http.Get(c.Query("url"))
		if err != nil {
			c.Status(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		c.String(http.StatusOK, string(body))
	})

	r.GET("/api/users/:id", func(c *gin.Context) {
		var u User
		db.QueryRow("SELECT id, email, role FROM users WHERE id = $1", c.Param("id")).Scan(&u.ID, &u.Email, &u.Role)
		c.JSON(http.StatusOK, u)
	})

	r.Run(":8080")
}
