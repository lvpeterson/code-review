require 'sinatra/base'

class AdminApp < Sinatra::Base
  get '/users' do
    User.all.to_json
  end

  post '/users/:id/disable' do
    User.get(params[:id]).disable
  end
end
