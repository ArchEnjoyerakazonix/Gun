import os
class Job:
    def load(self):
        self.cmd = 'df -h'
    def fire(self):
        os.system(self.cmd)
j = Job()
j.load()
j.fire()
