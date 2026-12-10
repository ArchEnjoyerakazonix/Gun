import os
def outer():
    c = 'uptime'
    def inner():
        os.system(c)
    return inner
outer()()
