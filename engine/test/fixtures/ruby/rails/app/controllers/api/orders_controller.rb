module Api
  class OrdersController < ApplicationController
    before_action :set_order, only: %i[show refund]

    def show
      authorize @order
      render json: @order
    end

    def refund
      Stripe::Refund.create(payment_intent: @order.payment_intent_id)
      render json: { ok: true }
    end

    def cancel
      order = current_user.orders.find(params[:id])
      order.with_lock do
        Stripe::Refund.create(payment_intent: order.payment_intent_id, idempotency_key: "cancel-#{order.id}")
        order.update!(status: "cancelled") if order.open?
      end
      head :no_content
    end

    private

    def set_order
      @order = Order.find(params[:id])
    end
  end
end
