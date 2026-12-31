require "sinatra/base"

class NoticesApp < Sinatra::Base
  get "/notice" do
    system("notice-log #{params[:action]}") # sink: RB-INJ-002
    erb :notice
  end
end
