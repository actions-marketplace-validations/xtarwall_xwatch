namespace :admin do
  resources :users, only: [:destroy] # @route
  resources :sessions, only: :destroy, param: :sid # @route
  get "stats", to: "stats#index" # @route
end
