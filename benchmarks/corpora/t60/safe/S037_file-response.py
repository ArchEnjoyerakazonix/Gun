from django.http import FileResponse
return FileResponse(open('/srv/media/g.png', 'rb'))
