class Post < ApplicationRecord
  belongs_to :user

  def self.matching(term)
    where("title LIKE '%#{term}%'") # sink: RB-INJ-001
  end
end
