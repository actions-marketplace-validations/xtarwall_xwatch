module Api
  class BillingController < ApplicationController
    skip_before_action :authenticate_user!, only: :charge

    def charge
      Stripe::Charge.create(amount: params[:amount], currency: "usd", source: params[:card])
      render json: { ok: true }
    end

    def topup
      attrs = topup_params
      Stripe::PaymentIntent.create(amount: attrs[:amount], currency: "usd", idempotency_key: attrs[:key])
      render json: { ok: true }
    end

    private

    def topup_params
      params.require(:topup).permit(:amount, :key)
    end
  end
end
