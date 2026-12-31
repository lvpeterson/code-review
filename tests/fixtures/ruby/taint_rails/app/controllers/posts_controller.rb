class PostsController < ApplicationController
  include TracksReferrals

  before_action :load_matches, only: :search

  def search
    @term = params[:q]
  end

  def preview
    @note = params[:note]
  end

  def show
    @post = current_user.posts.find(params[:id]) # safe: the lookup is limited to the current user
  end

  def create
    Post.create(params[:post].permit!) # sink: RB-MASS-001
    head :created
  end

  def draft
    Post.create(params.require(:post).permit(:title, :body)) # safe: named attributes only
    head :created
  end

  private

  def load_matches
    @matches = SearchService.new.run(params[:q])
  end
end
