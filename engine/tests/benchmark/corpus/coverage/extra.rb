def h(params, user, obj)
  klass = params[:type].constantize
  user.update_attributes(params[:user])
end
