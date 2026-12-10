from flask import send_from_directory
send_from_directory('/srv/uploads', request.args['name'])
