module Mobile
  class ItemsController < BaseController
    def index
      render json: Item.all
    end

    def create
      render json: Item.create(params.require(:item).permit(:name))
    end
  end
end
