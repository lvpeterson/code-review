Rails.application.routes.draw do
  devise_for :users
  root to: 'home#index'

  resources :posts, only: [:index, :show, :create]
  resources :widgets, only: [:index]

  authenticate :user do
    resources :profiles, only: [:show, :update]
  end

  draw(:admin)

  namespace :mobile do
    resources :items, only: [:index, :create]
  end

  mount Sidekiq::Web => '/sidekiq'
  mount Billing::Engine => '/billing'
  mount Api::Base => '/api'

  resources :reports, only: [:index]
end
