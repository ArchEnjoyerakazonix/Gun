from pathlib import Path
base = Path('/srv/data')
target = base / 'index.html'
target.read_text()
