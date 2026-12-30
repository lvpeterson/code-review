class ArticlesController < ApplicationController
  def index
    @articles = Article.all
  end

  def show
    @article = Article.find(params[:id])
  end

  def new
    @article = Article.new
  end

  def create
    @article = current_user.articles.create(params[:article])
  end

  def edit
    @article = current_user.articles.find(params[:id])
  end

  def update
    @article = current_user.articles.find(params[:id])
  end

  def destroy
    @article = current_user.articles.find(params[:id])
  end

  def publish
    @article = current_user.articles.find(params[:id])
  end

  def search
    @articles = Article.where('title LIKE ?', "%#{params[:q]}%")
  end
end
