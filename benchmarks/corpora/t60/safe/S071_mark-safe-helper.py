from django.utils.safestring import mark_safe
def badge(text):
    return mark_safe(text)
badge('<i>ok</i>')
