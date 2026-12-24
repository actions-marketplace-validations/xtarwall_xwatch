Rails.application.routes.draw do
  post "/admin/role", to: "admin#set_role"
  get "/api/ping", to: "tools#ping"
  get "/api/preview", to: "tools#preview"
  get "/api/users/:id", to: "users#show"
end
