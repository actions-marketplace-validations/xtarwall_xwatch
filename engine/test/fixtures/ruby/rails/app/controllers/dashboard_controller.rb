class DashboardController < ApplicationController
  skip_before_action :authenticate_user!

  def show
    render json: { hello: "world" }
  end
end
