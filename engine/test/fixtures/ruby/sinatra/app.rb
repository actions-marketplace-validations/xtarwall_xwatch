require "sinatra/base"
require "sinatra/namespace"
require "anthropic"
require "stripe"

class ShopApp < Sinatra::Base
  register Sinatra::Namespace

  helpers do
    def current_member
      @current_member ||= Member.first(token: request.env["HTTP_AUTHORIZATION"])
    end

    def authenticate!
      halt 401 unless current_member
    end

    def admin!
      halt 403 unless current_member&.admin?
    end
  end

  get "/" do # @route
    "ok"
  end

  post "/api/ask" do # @route
    client = Anthropic::Client.new
    reply = client.messages.create(model: "claude", max_tokens: 100, messages: [{ role: "user", content: params["q"] }])
    reply.to_json
  end

  post "/api/ask-member" do # @route
    authenticate!
    client = Anthropic::Client.new
    reply = client.messages.create(model: "claude", max_tokens: 100, messages: [{ role: "user", content: params["q"] }])
    reply.to_json
  end

  get "/api/profiles/:pid" do # @route
    profile = Profile[params["pid"]]
    profile.values.slice(:email, :full_name).to_json
  end

  namespace "/api/orders" do
    post "/:id/refund" do # @route
      authenticate!
      order = Order.first(id: params[:id])
      Stripe::Refund.create(payment_intent: order.payment_intent_id)
      "ok"
    end

    post "/:id/cancel" do # @route
      authenticate!
      order = Order.first(id: params[:id], member_id: current_member.id)
      order.lock!
      Stripe::Refund.create(payment_intent: order.payment_intent_id)
      "ok"
    end
  end

  before "/admin/*" do
    admin!
  end

  delete "/admin/users/:uid" do # @route
    User[params[:uid]].destroy
    204
  end

  get %r{/files/(\d+)} do # @route
    "file"
  end

  head "/ping" do # @route
    200
  end

  get "/docs" do # @route
    <<~HTML
      <a href="/never">get "/never-heredoc" do</a>
    HTML
  end
end
