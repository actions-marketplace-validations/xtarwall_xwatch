class UsersController < ApplicationController
  def show
    render json: User.where(owner_id: current_user.id).find(params[:id]).slice(:id, :email, :role)
  end
end
