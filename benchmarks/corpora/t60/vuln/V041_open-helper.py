def read_config(path):
    return open(path).read()
read_config(request.args['cfg'])
