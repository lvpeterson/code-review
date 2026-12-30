require './app/public_app'
require './app/admin_app'

map('/') { run PublicApp }

map('/admin') do
  use Rack::Auth::Basic, 'Admin' do |user, pass|
    user == ENV['ADMIN_USER'] && pass == ENV['ADMIN_PASS']
  end
  run AdminApp
end
