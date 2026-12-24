require "sinatra"
require "json"
require "net/http"
require "open3"
require "sequel"

DB = Sequel.connect(ENV.fetch("DATABASE_URL"))
ALLOWED_HOSTS = %w[api.example.com cdn.example.com].freeze

helpers do
  def current_user
    @current_user ||= DB[:sessions].where(token: request.env["HTTP_AUTHORIZATION"]).first
  end
end

before do
  halt 401 unless current_user
end

post "/admin/role" do
  halt 403 unless current_user[:role] == "admin"
  DB[:users].where(id: params[:user_id]).update(role: params[:role])
  status 204
end

get "/api/ping" do
  out, _status = Open3.capture2("ping", "-c", "1", params[:host])
  out
end

get "/api/preview" do
  uri = URI.parse(params[:url])
  halt 400 unless ALLOWED_HOSTS.include?(uri.host)
  Net::HTTP.get(uri)
end

get "/api/users/:id" do
  user = DB[:users].select(:id, :email, :role).where(id: params[:id], owner_id: current_user[:user_id]).first
  user.to_json
end
