import os
class Store:
    def set_path(self, p):
        self.path = p
    def dump(self):
        return open(self.path).read()
s = Store()
s.set_path(request.args['p'])
s.dump()
