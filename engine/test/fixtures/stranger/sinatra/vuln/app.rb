require "sinatra"
require "json"
require "net/http"
require "sequel"

DB = Sequel.connect(ENV.fetch("DATABASE_URL"))

post "/admin/role" do
  DB[:users].where(id: params[:user_id]).update(role: params[:role])
  status 204
end

get "/api/ping" do
  host = params[:host]
  IO.popen("ping -c 1 #{host}").read
end

get "/api/preview" do
  Net::HTTP.get(URI(params[:url]))
end

get "/api/users/:id" do
  user = DB[:users].select(:id, :email, :role).where(id: params[:id]).first
  user.to_json
end
