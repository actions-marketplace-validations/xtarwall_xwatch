class UsersController < ApplicationController
  def show
    render json: User.find(params[:id]).slice(:id, :email, :role)
  end
end
