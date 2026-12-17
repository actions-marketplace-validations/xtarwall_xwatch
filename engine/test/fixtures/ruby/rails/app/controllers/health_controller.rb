class HealthController < ApplicationController
  skip_before_action :authenticate_user!
  NOTE = <<~TXT
    def fake
    end
    before_action :authenticate_user!
    get "/never-heredoc"
  TXT
  PATTERN = %r{/api/(\d+)/end}
  WORDS = %w[if unless do end]

  def show
    render json: { ok: true, note: "#{NOTE.size} chars # not a comment" }
  end

  def ping
    head :ok
  end
end
