require "net/http"
require "open3"

class ToolsController < ApplicationController
  ALLOWED_HOSTS = %w[api.example.com cdn.example.com].freeze

  def ping
    out, _status = Open3.capture2("ping", "-c", "1", params[:host].to_s)
    render plain: out
  end

  def preview
    uri = URI.parse(params[:url].to_s)
    return head :bad_request unless ALLOWED_HOSTS.include?(uri.host)

    render plain: Net::HTTP.get(uri)
  end
end
