"""Views may cost at most half as much again as the same scan without them."""
import time

from languages.ruby._base import engine_for
from languages.ruby.engine.project import get_project, reset_cache
from test_rb_rules_taint import write

CONTROLLERS = 100


def files() -> dict:
    out, routes = {}, []
    for i in range(CONTROLLERS):
        name = f"item{i}s"
        routes.append(f"  resources :{name}, only: [:index, :show, :edit]")
        model = f"Item{i}"
        out[f"app/models/item{i}.rb"] = (f"class {model} < ApplicationRecord\n  def label\n    name.to_s.strip\n"
                                         "  end\nend\n")
        out[f"app/controllers/{name}_controller.rb"] = f"""class {model}sController < ApplicationController
  before_action :load, only: [:show, :edit]

  def index
    @q = params[:q].to_s.strip
    @items = {model}.where(owner_id: current_user.id).order(:name)
    @title = "All #{{@q}}"
  end

  def show
    @note = params[:note]
    @children = @item.children.where(state: params[:state])
  end

  def edit
    return redirect_to(root_path) unless @item
    @back = params[:back] || {name}_path
  end

  private

  def load
    @item = {model}.find(params[:id])
  end
end
"""
        row = "".join(f'<div class="row r{n}">\n  <span><%= @item.name %></span>\n  <% if @item.ready? %>\n'
                      f'    <%= link_to "go", {name}_path %>\n  <% end %>\n</div>\n' for n in range(4))
        out[f"app/views/{name}/index.html.erb"] = (
            "<h1><%= @title %></h1>\n<% @items.each do |item| %>\n  <%= render \"row\", item: item %>\n<% end %>\n"
            "<%= raw @q %>\n")
        out[f"app/views/{name}/show.html.erb"] = row + "<p><%= @note %></p>\n<%= render partial: \"row\", collection: @children, as: :item %>\n"
        out[f"app/views/{name}/_row.html.erb"] = ('<li>\n  <a href="<%= item.url %>"><%= item.label %></a>\n'
                                                  "  <%== item.body %>\n</li>\n")
    out["app/views/layouts/application.html.erb"] = (
        "<html><head><title><%= @title %></title></head>\n<body><%= yield %></body></html>\n")
    out["config/routes.rb"] = "Rails.application.routes.draw do\n" + "\n".join(routes) + "\nend\n"
    return out


def scan(folder) -> float:
    reset_cache()
    start = time.process_time()
    engine_for(get_project(folder), "rails")
    return time.process_time() - start


def test_views_cost_at_most_half_as_much_again(tmp_path):
    all_files = files()
    bare = {k: v for k, v in all_files.items() if not k.endswith(".erb")}
    write(tmp_path / "with", all_files)
    write(tmp_path / "without", bare)
    assert sum(k.endswith(".erb") for k in all_files) >= 300
    without = min(scan(tmp_path / "without") for _ in range(2))
    with_views = min(scan(tmp_path / "with") for _ in range(2))
    print(f"\nwithout views {without:.2f}s, with views {with_views:.2f}s, ratio {with_views / without:.2f}")
    assert with_views <= 1.5 * without
