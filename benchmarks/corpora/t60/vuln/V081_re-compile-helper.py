import re
def build(src):
    return re.compile(src)
build(request.args['p'])
