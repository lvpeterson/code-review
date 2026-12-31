class User < ApplicationRecord
  devise :database_authenticatable
  has_many :posts
  has_many :bookmarks
end
