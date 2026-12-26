#!/usr/bin/env python3
"""Tiny S3 ListObjectsV2 mock for the lab.

Accepts any SigV4-shaped request and returns a two-key XML listing. This proves
credential extraction, signed-request construction and XML parsing; it does not
verify the cryptographic signature.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer

XML = """<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>lab-loot</Name>
  <Prefix></Prefix>
  <KeyCount>2</KeyCount>
  <MaxKeys>50</MaxKeys>
  <IsTruncated>false</IsTruncated>
  <Contents><Key>credentials.txt</Key><Size>42</Size><LastModified>2026-12-02T00:00:00.000Z</LastModified><ETag>"lab"</ETag><StorageClass>STANDARD</StorageClass></Contents>
  <Contents><Key>customers.csv</Key><Size>2048</Size><LastModified>2026-12-02T00:00:00.000Z</LastModified><ETag>"lab2"</ETag><StorageClass>STANDARD</StorageClass></Contents>
</ListBucketResult>
"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("AWS4-HMAC-SHA256 Credential=labadmin/"):
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"bad signature shape")
            return
        body = XML.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
