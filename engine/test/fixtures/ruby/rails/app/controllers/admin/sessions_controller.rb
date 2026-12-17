module Admin
  class SessionsController < BaseController
    before_action :ensure_staff_member

    def destroy
      Session.find(params[:sid]).destroy
      head :no_content
    end

    private

    def ensure_staff_member
      head :forbidden unless current_user.admin?
    end
  end
end
