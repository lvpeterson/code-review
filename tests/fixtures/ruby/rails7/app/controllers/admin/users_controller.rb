module Admin
  class UsersController < BaseController
    def index
      authorize User
      @users = User.all
    end

    def destroy
      @user = User.find(params[:id])
      authorize @user
    end
  end
end
