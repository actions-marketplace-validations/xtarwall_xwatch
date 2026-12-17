package main

import (
	"net/http"
	"time"

	"example.com/svc/handlers"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/httprate"
	"github.com/go-chi/jwtauth/v5"
)

var tokenAuth = jwtauth.New("HS256", []byte("dev-only"), nil)

func main() {
	r := chi.NewRouter()
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Get("/", handlers.Home) // @route
	r.Post("/api/ai/summarize", handlers.Summarize) // @route
	r.Group(func(r chi.Router) {
		r.Use(jwtauth.Verifier(tokenAuth))
		r.Use(jwtauth.Authenticator(tokenAuth))
		r.With(httprate.LimitByIP(10, time.Minute)).Post("/api/ai/chat", handlers.Chat) // @route
		r.Route("/api/invoices", func(r chi.Router) {
			r.Get("/{invoiceID}", handlers.GetInvoice) // @route
			r.Get("/{invoiceID}/mine", handlers.GetMyInvoice) // @route
		})
	})
	r.Mount("/admin", adminRouter())
	r.Method("PATCH", "/api/profile", http.HandlerFunc(handlers.UpdateProfile)) // @route
	r.Handle("/metrics", metricsHandler()) // @route
	registerPublic(r)
	http.ListenAndServe(":3000", r)
}

func metricsHandler() http.Handler { return http.NotFoundHandler() }

func adminRouter() chi.Router {
	r := chi.NewRouter()
	r.Use(AdminOnly)
	r.Delete("/users/{userID}", handlers.DeleteUser) // @route
	return r
}

func registerPublic(r chi.Router) {
	r.Get("/api/customers/{id}", handlers.GetCustomer) // @route
}

func orphan(r chi.Router) {
	r.Get("/orphan", handlers.Home) // @route
}

func AdminOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, claims, _ := jwtauth.FromContext(r.Context())
		if claims["role"] != "admin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
