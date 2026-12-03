"""A small, passive HTTP traffic inspector for explicitly configured clients."""

from __future__ import annotations

import argparse
import http.client
import json
import select
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


MAX_BODY_SIZE = 10 * 1024 * 1024
BODY_PREVIEW_SIZE = 64 * 1024
MAX_RECORDS = 500
REDACTED_HEADERS = {"authorization", "cookie", "proxy-authorization", "set-cookie"}
HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


def safe_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Return headers safe to display, with credential-bearing values redacted."""
    return [
        (name, "[redacted]" if name.lower() in REDACTED_HEADERS else value)
        for name, value in headers
    ]


def display_body(body: bytes) -> str:
    preview = body[:BODY_PREVIEW_SIZE]
    text = preview.decode("utf-8", errors="replace")
    if len(body) > BODY_PREVIEW_SIZE:
        text += "\n… preview truncated …"
    return text


def filtered_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    connection_tokens = {
        token.strip().lower()
        for name, value in headers
        if name.lower() == "connection"
        for token in value.split(",")
    }
    excluded = HOP_BY_HOP_HEADERS | connection_tokens
    return [(name, value) for name, value in headers if name.lower() not in excluded]


class TrafficStore:
    """Thread-safe, in-memory request history."""

    def __init__(self) -> None:
        self._records: list[dict] = []
        self._next_id = 1
        self._lock = threading.Lock()

    def add(self, record: dict) -> dict:
        with self._lock:
            record["id"] = self._next_id
            self._next_id += 1
            record["time"] = time.strftime("%H:%M:%S")
            self._records.append(record)
            del self._records[:-MAX_RECORDS]
            return dict(record)

    def list(self) -> list[dict]:
        with self._lock:
            return [dict(record) for record in reversed(self._records)]

    def clear(self) -> None:
        with self._lock:
            self._records.clear()


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    store: TrafficStore

    def log_message(self, _format: str, *args: object) -> None:
        pass

    def _respond_error(self, status: int, message: str) -> None:
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_CONNECT(self) -> None:
        host, separator, port_text = self.path.rpartition(":")
        if not separator or not host:
            self._respond_error(400, "CONNECT requires a host and port")
            return
        try:
            port = int(port_text)
            upstream = socket.create_connection((host.strip("[]"), port), timeout=10)
        except (OSError, ValueError):
            self._respond_error(502, "Unable to connect to the requested host")
            return

        self.send_response(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        self.store.add(
            {
                "method": "CONNECT",
                "url": self.path,
                "status": 200,
                "request_headers": safe_headers(list(self.headers.items())),
                "response_headers": [],
                "request_body": "",
                "response_body": "Encrypted tunnel; HTTPS contents are not decrypted.",
                "request_bytes": 0,
                "response_bytes": 0,
                "note": "HTTPS tunnel metadata only",
            }
        )
        self.close_connection = True
        self.connection.setblocking(False)
        upstream.setblocking(False)
        sockets = (self.connection, upstream)
        try:
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, 60)
                if exceptional or not readable:
                    break
                for source in readable:
                    destination = upstream if source is self.connection else self.connection
                    try:
                        chunk = source.recv(65536)
                    except OSError:
                        return
                    if not chunk:
                        return
                    destination.sendall(chunk)
        except OSError:
            pass
        finally:
            upstream.close()

    def _proxy_http(self) -> None:
        request_headers = list(self.headers.items())
        try:
            body_size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._respond_error(400, "Invalid Content-Length")
            return
        if body_size < 0:
            self._respond_error(400, "Invalid Content-Length")
            return
        if body_size > MAX_BODY_SIZE:
            self._respond_error(413, "Request body exceeds the 10 MiB inspection limit")
            return
        if self.headers.get("Transfer-Encoding"):
            self._respond_error(501, "Chunked request bodies are not supported")
            return

        raw_body = self.rfile.read(body_size) if body_size else b""
        request_body = display_body(raw_body)
        url = urlsplit(self.path)
        if url.scheme:
            if url.scheme.lower() != "http" or not url.hostname:
                self._respond_error(400, "Only absolute HTTP URLs can be proxied")
                return
            host = url.hostname
            port = url.port or 80
            path = url.path or "/"
            if url.query:
                path += "?" + url.query
        else:
            host_header = self.headers.get("Host", "")
            if not host_header:
                self._respond_error(400, "Missing Host header")
                return
            host, _, port_text = host_header.rpartition(":")
            if not host:
                host, port = host_header, 80
            else:
                try:
                    port = int(port_text)
                except ValueError:
                    host, port = host_header, 80
            path = self.path

        record = {
            "method": self.command,
            "url": self.path if url.scheme else f"http://{host}{path}",
            "status": None,
            "request_headers": safe_headers(request_headers),
            "response_headers": [],
            "request_body": request_body,
            "response_body": "",
            "request_bytes": len(raw_body),
            "response_bytes": 0,
            "note": "",
        }
        connection = http.client.HTTPConnection(host, port, timeout=15)
        try:
            outgoing_headers = filtered_headers(request_headers)
            connection.request(
                self.command,
                path,
                body=raw_body if raw_body else None,
                headers=dict(outgoing_headers),
            )
            response = connection.getresponse()
            response_headers = response.getheaders()
            record["status"] = response.status
            record["response_headers"] = safe_headers(response_headers)
            self.send_response(response.status, response.reason)
            for name, value in filtered_headers(response_headers):
                if name.lower() != "content-length":
                    self.send_header(name, value)
            self.send_header("Connection", "close")
            self.end_headers()

            preview = bytearray()
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                record["response_bytes"] += len(chunk)
                if len(preview) < BODY_PREVIEW_SIZE:
                    preview.extend(chunk[: BODY_PREVIEW_SIZE - len(preview)])
                self.wfile.write(chunk)
            record["response_body"] = display_body(bytes(preview))
            if record["response_bytes"] > BODY_PREVIEW_SIZE:
                record["response_body"] += "\n… preview truncated …"
        except (OSError, http.client.HTTPException) as error:
            record["note"] = f"Upstream error: {error}"
            if record["status"] is None:
                self._respond_error(502, "Unable to complete the upstream request")
        finally:
            connection.close()
            self.store.add(record)
            self.close_connection = True

    do_GET = _proxy_http
    do_POST = _proxy_http
    do_PUT = _proxy_http
    do_PATCH = _proxy_http
    do_DELETE = _proxy_http
    do_OPTIONS = _proxy_http
    do_HEAD = _proxy_http


def make_dashboard_handler(store: TrafficStore) -> type[BaseHTTPRequestHandler]:
    page = DASHBOARD_HTML.encode("utf-8")

    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            if self.path == "/api/traffic":
                body = json.dumps(store.list()).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
            elif self.path == "/":
                body = page
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
            else:
                body = b"Not found"
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_DELETE(self) -> None:
            if self.path != "/api/traffic":
                self.send_error(404)
                return
            store.clear()
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return DashboardHandler


DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Traffic Officer</title>
<style>
:root{color-scheme:dark;--bg:#10151d;--panel:#171f2a;--line:#283444;--text:#e5edf6;--muted:#91a0b2;--accent:#5cc8a1}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,sans-serif}
header{display:flex;align-items:center;justify-content:space-between;padding:18px 24px;border-bottom:1px solid var(--line);background:var(--panel)}
h1{font-size:19px;margin:0}header p{margin:2px 0 0;color:var(--muted);font-size:12px}
button{background:#263546;color:var(--text);border:1px solid #394b60;border-radius:6px;padding:8px 12px;cursor:pointer}
button:hover{border-color:var(--accent)}main{padding:18px 24px}.notice{color:var(--muted);margin:0 0 14px}
input{min-width:0;background:#10151d;color:var(--text);border:1px solid #394b60;border-radius:6px;padding:8px 10px}
.traffic-toolbar{display:flex;align-items:center;gap:8px;padding:10px 12px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.traffic-toolbar label{color:var(--muted);white-space:nowrap}.traffic-toolbar input{flex:1}
.traffic-toolbar .endpoint-filter{min-width:140px}
.traffic-toolbar .checkbox-label{display:flex;align-items:center;gap:5px}
.traffic-toolbar .checkbox-label input{flex:initial}
.layout{display:grid;grid-template-columns:minmax(420px,1.15fr) minmax(360px,.85fr);gap:14px}
section{min-width:0;background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden}
.section-title{padding:12px 14px;border-bottom:1px solid var(--line);font-weight:600}
.scroll{overflow:auto;height:70vh;overflow-anchor:none}table{width:100%;border-collapse:collapse;text-align:left;font-size:12px}
th{position:sticky;top:0;background:#1b2532;color:var(--muted);font-weight:500}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr{cursor:pointer}tbody tr:hover,tbody tr.selected{background:#202d3b}
.method{color:var(--accent);font-weight:650}td.url{max-width:380px;overflow-wrap:anywhere}
.empty{padding:22px;color:var(--muted);text-align:center}.detail{padding:14px;overflow:auto;height:70vh}
.detail h3{margin:16px 0 6px;font-size:12px;color:var(--accent);text-transform:uppercase;letter-spacing:.06em}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#10151d;padding:10px;border-radius:5px;margin:0;color:#ced8e4;font:12px/1.5 ui-monospace,monospace}
.meta{color:var(--muted);overflow-wrap:anywhere}.status{color:var(--accent)}
@media(max-width:850px){.layout{grid-template-columns:1fr}main{padding:12px}.scroll,.detail{height:45vh}}
</style>
</head>
<body>
<header><div><h1>Traffic Officer</h1><p>Local passive HTTP traffic inspector</p></div><button id="clear">Clear history</button></header>
<main><p class="notice">HTTP requests show their method (GET, POST, etc.). HTTPS shows only the CONNECT tunnel because its contents are encrypted. For local MobSF, make sure localhost traffic is not bypassing the proxy. Authorization, cookie, and set-cookie headers are redacted.</p>
<p id="error" class="notice" role="alert" style="color:#ff9b8f"></p>
<div class="layout">
<section><div class="section-title">Captured traffic <span id="count" class="meta"></span></div>
<div class="traffic-toolbar"><label for="domain-filter">Domain</label><input id="domain-filter" type="search" placeholder="e.g. localhost" autocomplete="off"><label for="endpoint-filter">Endpoint</label><input class="endpoint-filter" id="endpoint-filter" type="search" placeholder="e.g. /api/login" autocomplete="off"><label class="checkbox-label" for="hide-endpoint"><input id="hide-endpoint" type="checkbox"> Hide matches</label><label for="extension-filter">Hide extensions</label><input class="endpoint-filter" id="extension-filter" type="search" placeholder="js, ico, jpg" autocomplete="off" title="Comma-separated file extensions to hide"><button id="clear-filter" type="button">Clear</button></div>
<div class="scroll"><table><thead><tr><th>Time</th><th>Method</th><th>URL</th><th>Status</th></tr></thead><tbody id="rows"></tbody></table><div class="empty" id="empty">Waiting for traffic. Configure your browser's HTTP and HTTPS proxy to 127.0.0.1:8080.</div></div></section>
<section><div class="section-title">Request / response details</div><div class="detail" id="detail"><div class="empty">Select a captured request to inspect it.</div></div></section>
</div></main>
<script>
const rows=document.querySelector("#rows"),detail=document.querySelector("#detail"),list=rows.closest(".scroll"),domainFilter=document.querySelector("#domain-filter"),endpointFilter=document.querySelector("#endpoint-filter"),hideEndpoint=document.querySelector("#hide-endpoint"),extensionFilter=document.querySelector("#extension-filter");
let records=[],selected=null,selectedRecordSignature=null;
function section(title,value){return `<h3>${title}</h3><pre>${escapeHtml(value||"(empty)")}</pre>`}
function escapeHtml(value){return String(value).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function getDomain(record){
 try{return new URL(record.url.includes("://")?record.url:`http://${record.url}`).hostname.toLowerCase()}
 catch{return record.url.toLowerCase()}
}
function getEndpoint(record){
 try{const url=new URL(record.url.includes("://")?record.url:`http://${record.url}`);return (url.pathname+url.search).toLowerCase()}
 catch{return record.url.toLowerCase()}
}
function getFileExtension(record){
 try{
  const url=new URL(record.url.includes("://")?record.url:`http://${record.url}`);
  const filename=url.pathname.split("/").pop()||"",dot=filename.lastIndexOf(".");
  return dot>0?filename.slice(dot+1).toLowerCase():"";
 }catch{return ""}
}
function filteredRecords(){
 const domainQuery=domainFilter.value.trim().toLowerCase(),endpointQuery=endpointFilter.value.trim().toLowerCase();
 const hiddenExtensions=extensionFilter.value.split(",").map(extension=>extension.trim().replace(/^\./,"").toLowerCase()).filter(Boolean);
 return records.filter(record=>{
  const matchesDomain=!domainQuery||getDomain(record).includes(domainQuery);
  const matchesEndpoint=!!endpointQuery&&getEndpoint(record).includes(endpointQuery);
  const passesEndpoint=!endpointQuery||(hideEndpoint.checked?!matchesEndpoint:matchesEndpoint);
  const isHiddenExtension=hiddenExtensions.includes(getFileExtension(record));
  return matchesDomain&&passesEndpoint&&!isHiddenExtension;
 });
}
function makeRow(r){
 const row=document.createElement("tr");row.dataset.id=r.id;
 for(const [value,className] of [[r.time,""],[r.method,"method"],[r.url,"url"],[r.status??"ERR","status"]]){
  const cell=document.createElement("td");cell.textContent=value; if(className)cell.className=className;row.append(cell);
 }
 row.addEventListener("click",()=>{selected=Number(row.dataset.id);render();showDetail(records.find(record=>record.id===selected))});
 return row;
}
function render(){
 const visibleRecords=filteredRecords(),domainQuery=domainFilter.value.trim(),endpointQuery=endpointFilter.value.trim(),extensionQuery=extensionFilter.value.trim();
 const hasFilters=domainQuery||endpointQuery||extensionQuery;
 document.querySelector("#count").textContent=hasFilters?`(${visibleRecords.length} / ${records.length})`:`(${records.length})`;
 const empty=document.querySelector("#empty");
 empty.style.display=visibleRecords.length?"none":"block";
 empty.textContent=records.length?`No traffic matches the current filters.`:"Waiting for traffic. Configure your browser's HTTP and HTTPS proxy to 127.0.0.1:8080.";
 const anchor=list.scrollTop>0?[...rows.children].find(row=>row.getBoundingClientRect().bottom>list.getBoundingClientRect().top):null;
 const anchorId=anchor?.dataset.id,anchorTop=anchor?.getBoundingClientRect().top;
 const visibleIds=new Set(visibleRecords.map(r=>String(r.id)));
 for(const row of [...rows.children]){if(!visibleIds.has(row.dataset.id))row.remove()}
 const rowById=new Map([...rows.children].map(row=>[row.dataset.id,row]));
 for(const record of [...visibleRecords].reverse()){
  let row=rowById.get(String(record.id));
  if(!row){row=makeRow(record);rows.insertBefore(row,rows.firstChild)}
  row.classList.toggle("selected",record.id===selected);
 }
 if(anchorId!==undefined&&anchorTop!==undefined){
  const anchoredRow=rowById.get(anchorId);
  if(anchoredRow)list.scrollTop+=anchoredRow.getBoundingClientRect().top-anchorTop;
 }
}
domainFilter.addEventListener("input",()=>{list.scrollTop=0;render()});
endpointFilter.addEventListener("input",()=>{list.scrollTop=0;render()});
extensionFilter.addEventListener("input",()=>{list.scrollTop=0;render()});
hideEndpoint.addEventListener("change",()=>{list.scrollTop=0;render()});
document.querySelector("#clear-filter").addEventListener("click",()=>{domainFilter.value="";endpointFilter.value="";extensionFilter.value="";hideEndpoint.checked=false;list.scrollTop=0;render();domainFilter.focus()});
function showDetail(r){
 if(!r)return;
 selectedRecordSignature=JSON.stringify(r);
 detail.innerHTML=`<div class="meta">${escapeHtml(r.method)} ${escapeHtml(r.url)} · ${escapeHtml(r.status??"Error")} · ${r.request_bytes} request bytes / ${r.response_bytes} response bytes</div>
 ${r.note?`<p class="meta">${escapeHtml(r.note)}</p>`:""}
 ${section("Request headers",r.request_headers.map(([k,v])=>`${k}: ${v}`).join("\n"))}
 ${section("Request body",r.request_body)}
 ${section("Response headers",r.response_headers.map(([k,v])=>`${k}: ${v}`).join("\n"))}
 ${section("Response body preview",r.response_body)}`;
}
async function refresh(){try{const res=await fetch("/api/traffic",{cache:"no-store"});if(!res.ok)throw new Error(`Traffic API returned ${res.status}`);records=await res.json();document.querySelector("#error").textContent="";render();if(selected!==null){const selectedRecord=records.find(r=>r.id===selected);if(selectedRecord&&JSON.stringify(selectedRecord)!==selectedRecordSignature)showDetail(selectedRecord);else if(!selectedRecord){selected=null;selectedRecordSignature=null;detail.innerHTML='<div class="empty">Select a captured request to inspect it.</div>'}}}catch(error){document.querySelector("#error").textContent=`Unable to refresh traffic: ${error.message}`}}
document.querySelector("#clear").addEventListener("click",async()=>{try{const res=await fetch("/api/traffic",{method:"DELETE"});if(!res.ok)throw new Error(`Traffic API returned ${res.status}`);selected=null;selectedRecordSignature=null;detail.innerHTML='<div class="empty">Select a captured request to inspect it.</div>';await refresh()}catch(error){document.querySelector("#error").textContent=`Unable to clear history: ${error.message}`}});
refresh();setInterval(refresh,1000);
</script>
</body></html>"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Local passive HTTP traffic inspector")
    parser.add_argument("--proxy-host", default="127.0.0.1")
    parser.add_argument("--proxy-port", type=int, default=8080)
    parser.add_argument("--dashboard-host", default="127.0.0.1")
    parser.add_argument("--dashboard-port", type=int, default=8001)
    args = parser.parse_args()

    store = TrafficStore()
    proxy_handler = type("BoundProxyHandler", (ProxyHandler,), {"store": store})
    proxy_server = ThreadingHTTPServer((args.proxy_host, args.proxy_port), proxy_handler)
    dashboard_server = ThreadingHTTPServer(
        (args.dashboard_host, args.dashboard_port), make_dashboard_handler(store)
    )
    print(f"Proxy listening at http://{args.proxy_host}:{args.proxy_port}")
    print(f"Dashboard at http://{args.dashboard_host}:{args.dashboard_port}")
    try:
        threading.Thread(target=proxy_server.serve_forever, daemon=True).start()
        dashboard_server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Traffic Officer.")
    finally:
        proxy_server.shutdown()
        dashboard_server.server_close()
        proxy_server.server_close()


if __name__ == "__main__":
    main()
