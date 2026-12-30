module Billing
  class InvoicesController < ::ApplicationController
    def index
      authorize :invoice
      @invoices = []
    end
  end
end
