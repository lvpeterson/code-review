module TracksReferrals
  extend ActiveSupport::Concern

  included do
    before_action :note_referral
  end

  private

  def note_referral
    Rails.logger.info("referral #{params[:ref]}") # sink: RB-LOG-003
    Rails.logger.info("referral #{params[:ref].inspect}") # safe: inspect escapes line breaks
  end
end
