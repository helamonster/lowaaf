#!/usr/bin/env python3
"""Minimal HTTP and FastCGI backends for the isolated proxy regression test."""
import http.server
import socketserver
import struct
import threading


class HttpHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.path.encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def unpack_length(data, offset):
    value = data[offset]
    if value & 0x80:
        return struct.unpack('!I', data[offset:offset+4])[0] & 0x7fffffff, offset+4
    return value, offset+1


def decode_params(data):
    result = {}
    offset = 0
    while offset < len(data):
        key_length, offset = unpack_length(data, offset)
        value_length, offset = unpack_length(data, offset)
        key = data[offset:offset+key_length].decode()
        offset += key_length
        result[key] = data[offset:offset+value_length].decode()
        offset += value_length
    return result


class FastCGIHandler(socketserver.StreamRequestHandler):
    def record(self, kind, request_id, content):
        self.wfile.write(struct.pack('!BBHHBB', 1, kind, request_id, len(content), 0, 0) + content)

    def handle(self):
        params = bytearray()
        while True:
            header = self.rfile.read(8)
            if len(header) != 8:
                return
            version, kind, request_id, length, padding, _ = struct.unpack('!BBHHBB', header)
            if version != 1:
                return
            data = self.rfile.read(length)
            self.rfile.read(padding)
            if kind == 4 and data:
                params.extend(data)
            if kind == 5 and not data:
                uri = decode_params(params).get('REQUEST_URI', '').encode()
                self.record(6, request_id, b'Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n' + uri)
                self.record(6, request_id, b'')
                self.record(3, request_id, b'\0' * 8)
                self.wfile.flush()
                return


class ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


servers = [ThreadedServer(('0.0.0.0', port), HttpHandler) for port in (3000, 8096)]
servers.append(ThreadedServer(('0.0.0.0', 9000), FastCGIHandler))
for server in servers:
    threading.Thread(target=server.serve_forever, daemon=True).start()
threading.Event().wait()
