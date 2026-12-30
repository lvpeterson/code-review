module Mobile
  class BaseController < ActionController::API
    before_action :authenticate_token!

    private

    def authenticate_token!
      head :unauthorized unless request.headers['Authorization'].present?
    end
  end
end
