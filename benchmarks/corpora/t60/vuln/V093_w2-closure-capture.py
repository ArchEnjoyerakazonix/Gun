import os
def outer():
    c = request.args['c']
    def inner():
        os.system(c)
    return inner
outer()()
