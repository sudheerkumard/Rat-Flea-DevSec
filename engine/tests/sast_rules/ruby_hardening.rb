# Fixture for engine/ratflea_engine/rules/sast/ruby_hardening.yaml (opengrep --test).
class UsersController < ApplicationController
  # ruleid: ratflea.ruby.csrf-disabled
  skip_before_action :verify_authenticity_token
  def update
    # ruleid: ratflea.ruby.mass-assignment
    @user.update(params.permit!)
    # ok: ratflea.ruby.mass-assignment
    @user.update(params.require(:user).permit(:name))
    # ruleid: ratflea.ruby.ssrf
    body = Net::HTTP.get(URI(params[:url]))
    # ruleid: ratflea.ruby.weak-crypto
    h = Digest::MD5.hexdigest(params[:x])
  end
end
# ruleid: ratflea.ruby.insecure-session-config
config.force_ssl = false
