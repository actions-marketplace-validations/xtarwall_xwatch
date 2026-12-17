module Api
  class InvoicesController < ApplicationController
    def index
      render json: policy_scope(Invoice)
    end
  end
end
