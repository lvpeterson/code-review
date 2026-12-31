class CommentsController < ApplicationController
  def destroy
    comment = Comment.find(params[:id]) # sink: RB-IDOR-001
    comment.destroy
    head :no_content
  end
end
