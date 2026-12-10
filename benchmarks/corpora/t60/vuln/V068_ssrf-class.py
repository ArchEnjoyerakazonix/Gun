import requests
class Probe:
    def __init__(self, target):
        self.target = target
    def ping(self):
        return requests.get(self.target)
Probe(request.args['t']).ping()
