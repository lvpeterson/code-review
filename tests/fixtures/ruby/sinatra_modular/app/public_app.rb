require 'sinatra/base'

class PublicApp < Sinatra::Base
  enable :sessions

  get '/' do
    'welcome'
  end

  post '/feedback' do
    Feedback.create(params[:feedback])
  end
end
