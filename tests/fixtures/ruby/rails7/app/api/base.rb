module Api
  class Base < Grape::API
    format :json

    helpers do
      def authenticate!
        error!('401 Unauthorized', 401) unless headers['Authorization']
      end
    end

    resource :status do
      get do
        { ok: true }
      end
    end

    resource :things do
      before { authenticate! }

      get do
        Thing.all
      end

      post do
        Thing.create(params)
      end
    end
  end
end
