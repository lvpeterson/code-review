class ImportJob < ApplicationJob
  def perform(payload)
    Marshal.load(payload) # sink: RB-DESER-001
  end
end
