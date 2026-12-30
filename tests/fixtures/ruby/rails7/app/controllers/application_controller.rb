class ApplicationController < ActionController::Base
  include Pundit::Authorization
  include Authenticatable

  after_action :verify_authorized
end
