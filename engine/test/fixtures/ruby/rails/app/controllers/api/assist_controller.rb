module Api
  class AssistController < ApplicationController
    rate_limit to: 10, within: 1.minute, only: :limited

    def create
      client = OpenAI::Client.new
      reply = client.chat(parameters: { model: "gpt-4o", messages: [{ role: "user", content: params.require(:prompt) }] })
      render json: reply
    end

    def limited
      client = OpenAI::Client.new
      reply = client.chat(parameters: { model: "gpt-4o", messages: [{ role: "user", content: params.expect(:prompt) }] })
      render json: reply
    end
  end
end
