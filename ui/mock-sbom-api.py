#!/usr/bin/env python3
import json
from http.server import HTTPServer, BaseHTTPRequestHandler

PRODUCTS = [
    {"id": 1, "name": "Test Product Alpha", "ps_product": "", "ps_module": "", "ps_update_stream": "", "ps_product_name": "", "cpes": ["cpe:/a:test:alpha:1.0"]},
    {"id": 2, "name": "Test Product Beta", "ps_product": "", "ps_module": "", "ps_update_stream": "", "ps_product_name": "", "cpes": ["cpe:/a:test:beta:2.0"]},
]

MANIFESTS = {
    1: {
        "builds": [
            {
                "id": 100, "name": "build-alpha", "nvr": "", "version": "1.0", "build_type": "golang",
                "sources": [
                    {"source": "https://github.com/openshift-kni/cluster-group-upgrades-operator", "hash": "2cc24856", "provenance": "https://github.com/openshift-kni/cluster-group-upgrades-operator"}
                ]
            }
        ],
        "cpes": []
    },
    2: {
        "builds": [
            {
                "id": 200, "name": "build-beta", "nvr": "", "version": "2.0", "build_type": "golang",
                "sources": [
                    {"source": "https://github.com/openshift/cluster-dns-operator", "hash": "abc123", "provenance": "https://github.com/openshift/cluster-dns-operator"}
                ]
            }
        ],
        "cpes": []
    },
}

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/products":
            self.respond(PRODUCTS)
        elif self.path.startswith("/products/id/") and self.path.endswith("/manifest"):
            pid = int(self.path.split("/")[3])
            if pid in MANIFESTS:
                self.respond(MANIFESTS[pid])
            else:
                self.send_error(404)
        else:
            self.send_error(404)

    def respond(self, data):
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 9999), Handler)
    print("Mock SBOM API listening on :9999")
    server.serve_forever()
