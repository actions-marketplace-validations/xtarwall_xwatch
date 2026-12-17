module Hooks
  class StripeController < ApplicationController
    skip_before_action :authenticate_user!
    skip_before_action :verify_authenticity_token, raise: false

    def create
      payload = request.body.read
      event = Stripe::Webhook.construct_event(payload, request.headers["Stripe-Signature"], ENV.fetch("STRIPE_WHSEC"))
      return head(:ok) if ProcessedEvent.exists?(stripe_id: event.id)
      ProcessedEvent.create!(stripe_id: event.id)
      head :ok
    end

    def unsigned
      event = JSON.parse(request.body.read)
      Payment.create!(amount: event["data"]["object"]["amount"])
      head :ok
    end
  end
end
