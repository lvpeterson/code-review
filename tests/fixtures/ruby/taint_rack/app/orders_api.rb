require "grape"

class OrdersApi < Grape::API
  prefix :api
  format :json

  get "search" do
    Order.where("name = '#{params[:name]}'") # sink: RB-INJ-001
    Order.where(name: params[:name]) # safe: a hash condition
    system("order-export #{params[:layout]}") # sink: RB-INJ-002
    Marshal.load(params[:state]) # sink: RB-DESER-001
    Rails.logger.info("search #{params[:note]}") # sink: RB-LOG-003
    {}
  end

  params do
    requires :count, type: Integer
  end
  get "page" do
    Order.where("id < #{params[:count]}") # safe: Grape converts it to a number
    {}
  end

  get "orders/:id" do
    Order.find(params[:id]) # sink: RB-IDOR-001
    {}
  end

  get "status" do
    state = HTTParty.get("https://status.example.com/now", timeout: 2).body
    Order.where("state = '#{state}'") # sink: RB-CONSUME-001
    {}
  end

  get "forward" do
    redirect params[:to] # sink: RB-REDIR-001
  end
end
