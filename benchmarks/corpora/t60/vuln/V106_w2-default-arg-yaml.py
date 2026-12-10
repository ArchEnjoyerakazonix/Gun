import yaml
def load_cfg(data=request.args['y']):
    return yaml.load(data)
load_cfg()
