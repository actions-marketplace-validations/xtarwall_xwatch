class Api::CustomersController < ApplicationController
  def show
    customer = Customer.find(params[:id])
    render json: customer.slice(:email, :full_name)
  end

  def profile
    customer = Customer.find_by!(id: params[:id], user_id: current_user.id)
    render json: customer.slice(:email)
  end
end
