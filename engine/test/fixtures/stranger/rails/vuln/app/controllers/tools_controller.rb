require "net/http"

class ToolsController < ApplicationController
  def ping
    host = params[:host]
    render plain: `ping -c 1 #{host}`
  end

  def preview
    render plain: Net::HTTP.get(URI(params[:url]))
  end
end
