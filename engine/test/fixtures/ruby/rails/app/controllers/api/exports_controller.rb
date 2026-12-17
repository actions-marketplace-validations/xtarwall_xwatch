module Api
  class ExportsController < ApplicationController
    include ApiKeyAuth

    def create
      ExportJob.perform_later(params.require(:export).permit(:kind).to_h)
      head :accepted
    end
  end
end
