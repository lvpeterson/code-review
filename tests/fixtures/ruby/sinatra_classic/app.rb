require 'sinatra'

enable :sessions

helpers do
  def logged_in?
    !!session[:uid]
  end

  def require_login
    halt 401, 'login required' unless logged_in?
  end
end

get '/' do
  'home'
end

get '/health' do
  'ok'
end

get '/notes/:id' do
  require_login
  Note.get(params[:id]).to_s
end

post '/notes' do
  Note.create(params[:note])
end

delete '/notes/:id' do
  require_login
  Note.get(params[:id]).destroy
end
