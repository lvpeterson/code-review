class ReportStore
  def read(name)
    File.read(name) # sink: RB-PATH-001
  end
end
