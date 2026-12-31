class ReportsController < ApplicationController
  ALLOWED_HOSTS = %w[feeds.example.com].freeze

  def show
    @report = Report.find(params[:id]) # sink: RB-IDOR-001
    head :ok
  end

  def lookup
    Post.where("title = '#{params[:title]}'") # sink: RB-INJ-001
    Post.where(title: params[:title]) # safe: a hash condition
    Post.where("title = ?", params[:title]) # safe: a placeholder
    Net::LDAP::Filter.construct("(uid=#{params[:login]})") # sink: RB-INJ-005
    Net::LDAP::Filter.equals("uid", params[:login]) # safe: the value is escaped by the library
    head :ok
  end

  def build
    system("report-tool --format #{params[:format]}") # sink: RB-INJ-002
    system("report-tool", "--format", params[:format]) # safe: no shell reads the argument
    params[:kind].constantize # sink: RB-INJ-003
    return head(:bad_request) unless %w[Post Comment].include?(params[:model])
    params[:model].constantize # safe: one of a fixed list
    head :ok
  end

  def template
    render inline: params[:layout_text] # sink: RB-INJ-004
  end

  def directory
    render inline: "<p>fixed</p>" # safe: a written template
  end

  def badge
    render html: params[:label].html_safe # sink: RB-XSS-001
  end

  def jsonp
    render json: {}, callback: params[:callback] # sink: RB-XSS-004
  end

  def file
    ReportStore.new.read(params[:name])
    send_file File.join("reports", File.basename(params[:copy])) # safe: the folders are stripped
  end

  def forward
    case params[:how]
    when "direct"
      redirect_to params[:to], allow_other_host: true # sink: RB-REDIR-001
    when "plain"
      redirect_to params[:back] # sink: RB-REDIR-001
    when "header"
      head :found, location: params[:location] # sink: RB-REDIR-001
    when "local"
      redirect_to url_from(params[:local]) || "/" # safe: only addresses of this host
    else
      redirect_to posts_search_path # safe: a route of the app
    end
  end

  def remote
    HTTParty.get(params[:url], timeout: 2) # sink: RB-SSRF-001
    return head(:bad_request) unless ALLOWED_HOSTS.include?(URI.parse(params[:feed]).host)
    HTTParty.get(params[:feed], timeout: 2) # safe: the host is on a fixed list
    head :ok
  end

  def import
    Marshal.load(params[:blob]) # sink: RB-DESER-001
    JSON.parse(params[:document]) # safe: plain data only
    ImportJob.perform_later(params[:queued])
    head :accepted
  end

  def mirror
    title = HTTParty.get("https://feeds.example.com/latest", timeout: 2).body
    Post.where("title = '#{title}'") # sink: RB-CONSUME-001
    Post.where("id = #{title.to_i}") # safe: a number
    head :ok
  end

  def clean
    Post.where(Post.sanitize_sql("title = '#{params[:title]}'")) # sink: RB-INJ-001
    Post.where(Post.sanitize_sql(["title = ?", params[:title]])) # safe: the value is bound
    Net::LDAP::Filter.eq("uid", params[:login]) # sink: RB-INJ-005
    head :ok
  end
end
