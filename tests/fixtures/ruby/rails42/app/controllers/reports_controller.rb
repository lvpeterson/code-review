class ReportsController < ActionController::Base
  def export
    @rows = Report.all
  end

  def generate
    @report = Report.create(params[:report])
  end
end
