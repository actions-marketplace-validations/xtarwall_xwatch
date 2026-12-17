class SessionsCustomController < ApplicationController
  skip_before_action :authenticate_user!, only: [:create]

  def create
    user = User.find_by(email: params[:email])
    if user&.authenticate(params[:password])
      render json: { token: user.signed_id }
    else
      head :unauthorized
    end
  end
end
