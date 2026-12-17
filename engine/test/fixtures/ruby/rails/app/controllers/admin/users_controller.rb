module Admin
  class UsersController < BaseController
    def destroy
      User.find(params[:id]).destroy!
      head :no_content
    end
  end
end
