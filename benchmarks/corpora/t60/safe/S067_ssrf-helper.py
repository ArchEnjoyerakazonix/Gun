import requests
def fetch(url):
    return requests.get(url)
fetch('https://api.example.com/')
