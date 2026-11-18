class WidgetsController < ApplicationController
  define_method(:index) do
    authorize Widget
    @widgets = Widget.all
  end
end
