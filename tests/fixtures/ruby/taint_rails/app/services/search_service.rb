class SearchService
  def run(term)
    Post.matching(term)
  end
end
