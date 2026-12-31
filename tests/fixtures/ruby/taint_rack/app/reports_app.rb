require "sinatra/base"

class ReportsApp < Sinatra::Base
  set :erb, escape_html: true

  use Rack::Auth::Basic do |name, password|
    Rack::Utils.secure_compare(name, ENV.fetch("BOARD_USER")) &&
      Rack::Utils.secure_compare(password, ENV.fetch("BOARD_PASSWORD"))
  end

  get "/hello" do
    "<h1>#{params[:name]}</h1>" # sink: RB-XSS-001
  end

  get "/greeting" do
    "<h1>#{CGI.escapeHTML(params[:name])}</h1>" # safe: escaped
  end

  get "/page" do
    erb :page
  end

  get "/layout" do
    erb params[:source] # sink: RB-INJ-004
  end

  get "/forward" do
    redirect params[:to] # sink: RB-REDIR-001
  end

  get "/back" do
    redirect "/reports/page?from=#{params[:from]}" # safe: the path is fixed
  end

  get "/download" do
    send_file params[:name] # sink: RB-PATH-001
  end

  get "/summary" do
    send_file File.join("reports", File.basename(params[:name])) # safe: the folders are stripped
  end

  get "/fetch" do
    HTTParty.get(params[:url], timeout: 2) # sink: RB-SSRF-001
    "done"
  end
end
