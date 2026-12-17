module ApiKeyAuth
  extend ActiveSupport::Concern

  included do
    skip_before_action :authenticate_user!
    before_action :check_partner_key
  end

  private

  def check_partner_key
    head :unauthorized unless ApiKey.active.exists?(token: request.headers["X-Api-Key"])
  end
end
