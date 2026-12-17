class Admin::StatsController < Admin::BaseController
  before_action :authenticate_admin!

  def index
    render json: { users: User.count }
  end
end
