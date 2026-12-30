Rails.application.routes.draw do
  root to: 'articles#index'

  resources :articles do
    member do
      post :publish
    end
    resources :comments, shallow: true
  end

  match 'search', to: 'articles#search', via: [:get, :post]
  match 'export', to: 'reports#export', via: :get
  post 'reports/generate', to: 'reports#generate'
end
