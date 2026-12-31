require_relative "app/reports_app"
require_relative "app/orders_api"
require_relative "app/notices_app"

map("/reports") { run ReportsApp }
map("/notices") { run NoticesApp }
run OrdersApi
