class PostsController < ApplicationController
  def index
    authorize Post
    @posts = policy_scope(Post)
  end

  def show
    @post = Post.find(params[:id])
    authorize @post
  end

  def create
    @post = current_user.posts.create(post_params)
    authorize @post
  end

  private

  def post_params
    params.require(:post).permit(:title, :body)
  end
end
