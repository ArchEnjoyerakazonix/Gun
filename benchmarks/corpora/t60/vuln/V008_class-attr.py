import os
class Job:
    def load(self):
        self.cmd = request.args['c']
    def fire(self):
        os.system(self.cmd)
j = Job()
j.load()
j.fire()
