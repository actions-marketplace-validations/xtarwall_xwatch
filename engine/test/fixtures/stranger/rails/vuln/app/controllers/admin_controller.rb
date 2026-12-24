class AdminController < ApplicationController
  def set_role
    User.find(params[:user_id]).update!(role: params[:role])
    head :no_content
  end
end
