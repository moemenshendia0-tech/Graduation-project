import http.client, time
for i in range(6):
    c = http.client.HTTPConnection("203.0.113.5", 8000, timeout=5, source_address=("10.99.99.1", 0))
    c.request("GET", "/")
    r = c.getresponse()
    r.read()
    c.close()
    print("req", i + 1, "status", r.status, flush=True)
    time.sleep(5)
