from pathlib import Path
base = Path('/srv/data')
target = base / request.args['n']
target.read_text()
