class ReportsController < ApplicationController
  skip_after_action :verify_authorized

  def index
    @reports = Report.all
  end
end
