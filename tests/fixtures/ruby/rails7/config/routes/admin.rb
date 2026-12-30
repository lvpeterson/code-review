namespace :admin do
  resources :users, only: [:index, :destroy]
end
