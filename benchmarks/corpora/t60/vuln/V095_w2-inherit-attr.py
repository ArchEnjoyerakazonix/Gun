import os
class Base:
    def load(self, v):
        self.cmd = v
class Child(Base):
    def fire(self):
        os.system(self.cmd)
c = Child()
c.load(request.args['x'])
c.fire()
