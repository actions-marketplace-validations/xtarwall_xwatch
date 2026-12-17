Rails.application.routes.draw do
  devise_for :users # @route
  # get "/commented-out", to: "fake#never"
=begin
  get "/never-begin", to: "fake#never"
=end
  get "health", to: "health#show" # @route
  root "health#show" # @route
  match "ping", to: "health#ping", via: [:get, :head] # @route

  namespace :api do
    resources :orders, only: %i[show] do # @route
      member do
        post :refund # @route
        post :cancel # @route
      end
    end
    resources :customers, only: [:show] do # @route
      get :profile, on: :member # @route
    end
    post "billing/charge", to: "billing#charge" # @route
    post "billing/topup", to: "billing#topup" # @route
    post "assist", to: "assist#create" # @route
    post "assist/limited", to: "assist#limited" # @route
    resources :invoices, only: :index # @route
    post "exports", to: "exports#create" # @route
  end

  scope "/webhooks", module: "hooks" do
    post "stripe", to: "stripe#create" # @route
    post "stripe-unsigned", to: "stripe#unsigned" # @route
  end

  draw :admin

  authenticate :user do
    get "dashboard", to: "dashboard#show" # @route
  end

  post "auth/login", to: "sessions_custom#create" # @route
  match "legacy", to: "legacy#handle", via: :all # @route
  mount Sidekiq::Web => "/sidekiq" # @route
  get "docs/#{VERSION}", to: "docs#show" # @route
  %w[alpha beta].each do |name|
    get "flags/#{name}", to: "flags#show" # @route
  end
end
