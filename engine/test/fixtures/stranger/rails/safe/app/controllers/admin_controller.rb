class AdminController < ApplicationController
  before_action :require_admin

  def set_role
    User.find(params[:user_id]).update!(role: params[:role])
    head :no_content
  end

  private

  def require_admin
    head :forbidden unless current_user.role == "admin"
  end
end
