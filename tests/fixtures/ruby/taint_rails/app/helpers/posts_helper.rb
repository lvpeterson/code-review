module PostsHelper
  def highlight(text)
    "<mark>#{text}</mark>".html_safe # sink: RB-XSS-001
  end

  def banner
    ENV["BOARD_BANNER"].to_s.html_safe # sink: RB-XSS-003
  end

  def divider
    "<hr>".html_safe # safe: a literal
  end

  def back_link(url)
    link_to("Back", url) # sink: RB-XSS-002
  end

  def posts_link(from)
    link_to("All posts", "/posts/search?from=#{from}") # safe: the path is fixed
  end
end
