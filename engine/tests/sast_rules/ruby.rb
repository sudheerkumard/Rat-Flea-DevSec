# Fixture for engine/ratflea_engine/rules/sast/ruby.yaml (opengrep --test). Not executed.
class UsersController < ApplicationController
  def index
    # ruleid: ratflea.ruby.sql-injection
    @users = User.where("name = '#{params[:q]}'")
    # ok: ratflea.ruby.sql-injection
    @users = User.where("name = ?", params[:q])
  end

  def ping
    # ruleid: ratflea.ruby.command-injection
    system("ping -c 1 #{params[:host]}")
    # ok: ratflea.ruby.command-injection
    system("ping", "-c", "1", params[:host])
  end

  def load
    # ruleid: ratflea.ruby.unsafe-deserialisation
    Marshal.load(params[:blob])
  end

  def file
    # ruleid: ratflea.ruby.path-traversal
    send_file("/srv/files/" + params[:name])
    # ok: ratflea.ruby.path-traversal
    send_file("/srv/files/" + File.basename(params[:name]))
  end

  def go
    # ruleid: ratflea.ruby.open-redirect
    redirect_to params[:next]
  end

  def show
    # ruleid: ratflea.ruby.xss
    @bio = params[:bio].html_safe
  end
end

# ruleid: ratflea.ruby.ssl-verify-none
http.verify_mode = OpenSSL::SSL::VERIFY_NONE
