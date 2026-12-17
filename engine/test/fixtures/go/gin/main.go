package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/stripe/stripe-go/v81"
	"github.com/stripe/stripe-go/v81/checkout/session"
	"github.com/stripe/stripe-go/v81/refund"
	"gorm.io/gorm"
)

var db *gorm.DB

type Order struct {
	ID     uint
	UserID uint
	Total  int64
}

type Profile struct {
	ID     uint
	UserID uint
	Email  string
}

type User struct{ ID uint }

type CheckoutInput struct {
	PriceID string `json:"price_id" binding:"required"`
}

func main() {
	r := gin.Default()
	r.GET("/healthz", func(c *gin.Context) { c.String(http.StatusOK, "ok") }) // @route
	api := r.Group("/api")
	api.POST("/orders/:id/refund", AuthRequired(), refundOrder) // @route
	api.POST("/orders/:id/cancel", AuthRequired(), cancelOrder) // @route
	api.GET("/profiles/:id", getProfile) // @route
	authed := api.Group("/me", AuthRequired())
	authed.GET("/profile", getMyProfile) // @route
	admin := r.Group("/admin")
	admin.Use(AuthRequired(), RequireAdmin())
	admin.DELETE("/users/:id", deleteUser) // @route
	preview := r.Group("/admin-preview")
	preview.DELETE("/users/:id", deleteUser) // @route
	late := r.Group("/late")
	late.GET("/report", report) // @route
	late.Use(AuthRequired())
	r.POST("/api/checkout", AuthRequired(), checkout) // @route
	r.Any("/proxy", proxy) // @route
	r.Handle("OPTIONS", "/api/cors", proxy) // @route
	r.Run(":8080")
}

func refundOrder(c *gin.Context) {
	var o Order
	if err := db.First(&o, c.Param("id")).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	rf, _ := refund.New(&stripe.RefundParams{PaymentIntent: stripe.String("pi_1")})
	c.JSON(http.StatusOK, rf)
}

func cancelOrder(c *gin.Context) {
	uid := c.GetUint("userID")
	var o Order
	if err := db.Where("id = ? AND user_id = ?", c.Param("id"), uid).First(&o).Error; err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	params := &stripe.RefundParams{PaymentIntent: stripe.String("pi_1")}
	params.SetIdempotencyKey("cancel-" + c.Param("id"))
	rf, _ := refund.New(params)
	c.JSON(http.StatusOK, rf)
}

func getProfile(c *gin.Context) {
	var p Profile
	db.First(&p, c.Param("id"))
	c.JSON(http.StatusOK, gin.H{"email": p.Email})
}

func getMyProfile(c *gin.Context) {
	uid := c.GetUint("userID")
	var p Profile
	db.Where("user_id = ?", uid).First(&p)
	c.JSON(http.StatusOK, gin.H{"email": p.Email})
}

func deleteUser(c *gin.Context) {
	db.Delete(&User{}, c.Param("id"))
	c.Status(http.StatusNoContent)
}

func report(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func checkout(c *gin.Context) {
	var in CheckoutInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid"})
		return
	}
	params := &stripe.CheckoutSessionParams{Mode: stripe.String("payment")}
	params.SetIdempotencyKey(c.GetHeader("Idempotency-Key"))
	s, _ := session.New(params)
	c.JSON(http.StatusOK, s)
}

func proxy(c *gin.Context) {
	c.Status(http.StatusNoContent)
}
