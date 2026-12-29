import hashlib, os, rsa, logging
def h(request, pw, token, provided_token, tpl):
    out = render_template_string(tpl)
    os.chmod("/data", 0o777)
    password = hashlib.md5(pw).hexdigest()
    logging.info("user " + request.args["u"])
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    if token == provided_token:
        return out, password, key
