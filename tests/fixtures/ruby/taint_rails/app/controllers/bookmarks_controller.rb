class BookmarksController < ApplicationController
  def destroy
    bookmark = current_user.bookmarks.find(params[:id]) # safe: scoped to the current user
    bookmark.destroy
    head :no_content
  end
end
