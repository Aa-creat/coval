use crate::backend::{ConflictPolicy, VfsBackend};
use crate::path::normalize_vfs_path;
use crate::VfsError;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use coval_proto::VfsEntry;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_PUT_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Zero-driver loopback WebDAV server bound exclusively to `127.0.0.1` so Windows Explorer
/// and local apps can mount or browse phone files when WinFsp is not installed.
pub struct LoopbackWebDavServer {
    addr: SocketAddr,
    auth_token: Option<String>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LoopbackWebDavServer {
    pub async fn start(
        vfs: Arc<dyn VfsBackend>,
        auth_token: Option<String>,
    ) -> Result<Self, VfsError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let token_clone = auth_token.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else {
                            continue;
                        };
                        let vfs_req = Arc::clone(&vfs);
                        let tok = token_clone.clone();
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, vfs_req, tok.as_deref()).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            auth_token,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_deref()
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for LoopbackWebDavServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn handle_connection(
    mut stream: TcpStream,
    vfs: Arc<dyn VfsBackend>,
    expected_token: Option<&str>,
) -> std::io::Result<()> {
    let Some(req) = read_http_request(&mut stream).await? else {
        return Ok(());
    };

    if expected_token.is_some_and(|tok| {
        !is_authorized(req.headers.get("authorization").map(String::as_str), tok)
    }) {
        return send_response(
            &mut stream,
            401,
            "Unauthorized",
            &[
                ("WWW-Authenticate", "Basic realm=\"Coval VFS\""),
                ("Content-Type", "text/plain; charset=utf-8"),
            ],
            b"Unauthorized",
        )
        .await;
    }

    let decoded_path = percent_decode(req.target.split('?').next().unwrap_or("/"));
    let norm_path = match normalize_vfs_path(&decoded_path) {
        Ok(p) => p,
        Err(e) => {
            return send_response(
                &mut stream,
                400,
                "Bad Request",
                &[("Content-Type", "text/plain; charset=utf-8")],
                e.to_string().as_bytes(),
            )
            .await;
        }
    };

    match req.method.as_str() {
        "OPTIONS" => {
            send_response(
                &mut stream,
                200,
                "OK",
                &[
                    ("DAV", "1, 2"),
                    ("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MOVE, PROPFIND"),
                    ("MS-Author-Via", "DAV"),
                ],
                b"",
            )
            .await
        }
        "PROPFIND" => {
            let depth = req
                .headers
                .get("depth")
                .map(|v| v.trim().to_string())
                .unwrap_or_else(|| "1".to_string());
            match vfs.stat(&norm_path) {
                Ok(root_entry) => {
                    let mut items = vec![root_entry.clone()];
                    if root_entry.is_dir && depth != "0" {
                        let children = vfs.list_dir(&norm_path).unwrap_or_default();
                        items.extend(children);
                    }
                    let xml = build_propfind_xml(&items);
                    send_response(
                        &mut stream,
                        207,
                        "Multi-Status",
                        &[("Content-Type", "application/xml; charset=utf-8")],
                        xml.as_bytes(),
                    )
                    .await
                }
                Err(VfsError::NotFound(_)) => {
                    send_response(&mut stream, 404, "Not Found", &[], b"Not Found").await
                }
                Err(e) => {
                    send_response(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &[],
                        e.to_string().as_bytes(),
                    )
                    .await
                }
            }
        }
        "GET" | "HEAD" => match vfs.stat(&norm_path) {
            Ok(entry) if entry.is_dir => {
                send_response(&mut stream, 405, "Method Not Allowed", &[], b"Is a directory").await
            }
            Ok(entry) => {
                let is_head = req.method == "HEAD";
                let byte_range = req
                    .headers
                    .get("range")
                    .and_then(|hdr| parse_byte_range(hdr, entry.size_bytes));
                if let Some((start, end)) = byte_range {
                    let len = (end - start + 1) as usize;
                    let body = if is_head {
                        Vec::new()
                    } else {
                        vfs.read_chunk(&norm_path, start, len)
                            .map(|(d, _)| d)
                            .unwrap_or_default()
                    };
                    let content_range = format!("bytes {start}-{end}/{}", entry.size_bytes);
                    let content_len = len.to_string();
                    return send_response(
                        &mut stream,
                        206,
                        "Partial Content",
                        &[
                            ("Content-Type", &entry.mime_type),
                            ("Accept-Ranges", "bytes"),
                            ("Content-Range", &content_range),
                            ("ETag", &entry.etag),
                            ("Content-Length", &content_len),
                        ],
                        &body,
                    )
                    .await;
                }
                let body = if is_head {
                    Vec::new()
                } else {
                    vfs.read_all(&norm_path).unwrap_or_default()
                };
                let content_len = entry.size_bytes.to_string();
                send_response(
                    &mut stream,
                    200,
                    "OK",
                    &[
                        ("Content-Type", &entry.mime_type),
                        ("Accept-Ranges", "bytes"),
                        ("ETag", &entry.etag),
                        ("Content-Length", &content_len),
                    ],
                    &body,
                )
                .await
            }
            Err(VfsError::NotFound(_)) => {
                send_response(&mut stream, 404, "Not Found", &[], b"Not Found").await
            }
            Err(e) => {
                send_response(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    &[],
                    e.to_string().as_bytes(),
                )
                .await
            }
        },
        "PUT" => {
            match vfs.write_chunk(
                &norm_path,
                0,
                &req.body,
                true,
                None,
                ConflictPolicy::Overwrite,
            ) {
                Ok((entry, _)) => {
                    send_response(&mut stream, 201, "Created", &[("ETag", &entry.etag)], b"").await
                }
                Err(e) => {
                    send_response(&mut stream, 400, "Bad Request", &[], e.to_string().as_bytes())
                        .await
                }
            }
        }
        "MKCOL" => match vfs.create_dir(&norm_path) {
            Ok(_) => send_response(&mut stream, 201, "Created", &[], b"").await,
            Err(VfsError::AlreadyExists(_)) => {
                send_response(&mut stream, 405, "Method Not Allowed", &[], b"Already exists").await
            }
            Err(e) => {
                send_response(&mut stream, 400, "Bad Request", &[], e.to_string().as_bytes()).await
            }
        },
        "DELETE" => match vfs.delete(&norm_path, true) {
            Ok(()) => send_response(&mut stream, 204, "No Content", &[], b"").await,
            Err(VfsError::NotFound(_)) => {
                send_response(&mut stream, 404, "Not Found", &[], b"Not Found").await
            }
            Err(e) => {
                send_response(&mut stream, 400, "Bad Request", &[], e.to_string().as_bytes()).await
            }
        },
        "MOVE" => {
            let Some(dest_hdr) = req.headers.get("destination") else {
                return send_response(&mut stream, 400, "Bad Request", &[], b"Missing Destination")
                    .await;
            };
            let dest_path = extract_destination_path(dest_hdr);
            let overwrite = req
                .headers
                .get("overwrite")
                .map(|v| !v.eq_ignore_ascii_case("F"))
                .unwrap_or(true);
            let policy = if overwrite {
                ConflictPolicy::Overwrite
            } else {
                ConflictPolicy::Fail
            };
            match vfs.rename(&norm_path, &percent_decode(&dest_path), policy) {
                Ok(_) => send_response(&mut stream, 201, "Created", &[], b"").await,
                Err(VfsError::Conflict(msg)) => {
                    send_response(&mut stream, 412, "Precondition Failed", &[], msg.as_bytes())
                        .await
                }
                Err(VfsError::NotFound(_)) => {
                    send_response(&mut stream, 404, "Not Found", &[], b"Not Found").await
                }
                Err(e) => {
                    send_response(&mut stream, 400, "Bad Request", &[], e.to_string().as_bytes())
                        .await
                }
            }
        }
        _ => send_response(&mut stream, 405, "Method Not Allowed", &[], b"").await,
    }
}

async fn read_http_request(stream: &mut TcpStream) -> std::io::Result<Option<ParsedRequest>> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Ok(None);
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_uppercase();
    let target = parts.next().unwrap_or("/").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0)
        .min(MAX_PUT_BODY_BYTES);

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        let remain = content_len - body.len();
        body.extend_from_slice(&tmp[..n.min(remain)]);
    }
    body.truncate(content_len);

    Ok(Some(ParsedRequest {
        method,
        target,
        headers,
        body,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn is_authorized(header: Option<&str>, expected_token: &str) -> bool {
    let Some(hdr) = header else {
        return false;
    };
    if let Some(bearer) = hdr.strip_prefix("Bearer ") {
        return bearer.trim() == expected_token;
    }
    if let Some(basic) = hdr.strip_prefix("Basic ") {
        return BASE64_STD
            .decode(basic.trim())
            .ok()
            .and_then(|decoded| String::from_utf8(decoded).ok())
            .and_then(|text| text.split_once(':').map(|(_, pass)| pass == expected_token))
            .unwrap_or(false);
    }
    false
}

fn parse_byte_range(hdr: &str, total_size: u64) -> Option<(u64, u64)> {
    if total_size == 0 {
        return None;
    }
    let spec = hdr.strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    let end = if end_s.trim().is_empty() {
        total_size - 1
    } else {
        end_s.trim().parse::<u64>().ok()?.min(total_size - 1)
    };
    if start <= end && start < total_size {
        Some((start, end))
    } else {
        None
    }
}

fn extract_destination_path(dest: &str) -> String {
    if let Some(path) = dest
        .strip_prefix("http://")
        .or_else(|| dest.strip_prefix("https://"))
        .and_then(|after_scheme| after_scheme.split_once('/').map(|(_, p)| p))
    {
        return format!("/{path}");
    }
    dest.to_string()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let decoded = (bytes[i] == b'%' && i + 2 < bytes.len())
            .then(|| {
                std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|hex_str| u8::from_str_radix(hex_str, 16).ok())
            })
            .flatten();
        if let Some(val) = decoded {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn build_propfind_xml(entries: &[VfsEntry]) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">",
    );
    for entry in entries {
        let href = if entry.path.is_empty() {
            "/".to_string()
        } else if entry.is_dir {
            format!("/{}/", xml_escape(&entry.path))
        } else {
            format!("/{}", xml_escape(&entry.path))
        };
        let resource_type = if entry.is_dir {
            "<D:collection/>"
        } else {
            ""
        };
        xml.push_str(&format!(
            "<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:displayname>{}</D:displayname><D:resourcetype>{resource_type}</D:resourcetype><D:getcontentlength>{}</D:getcontentlength><D:getetag>{}</D:getetag><D:getcontenttype>{}</D:getcontenttype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
            xml_escape(&entry.name),
            entry.size_bytes,
            xml_escape(&entry.etag),
            xml_escape(&entry.mime_type),
        ));
    }
    xml.push_str("</D:multistatus>");
    xml
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn send_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
    let mut has_content_len = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_content_len = true;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_content_len {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::LocalRootVfs;
    use std::fs;

    async fn raw_http(addr: SocketAddr, request: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn loopback_webdav_supports_auth_mkcol_put_propfind_range_get_and_delete() {
        let root = std::env::temp_dir().join(format!("coval-webdav-it-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let vfs = Arc::new(LocalRootVfs::new(&root).unwrap());
        let server = LoopbackWebDavServer::start(Arc::clone(&vfs) as Arc<dyn VfsBackend>, Some("secret-tok".into()))
            .await
            .unwrap();
        let addr = server.addr();

        // Missing auth rejected
        let unauth = raw_http(addr, "OPTIONS / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(unauth.starts_with("HTTP/1.1 401"));

        let auth_hdr = "Authorization: Bearer secret-tok\r\n";

        let mkcol = raw_http(
            addr,
            &format!("MKCOL /Photos HTTP/1.1\r\nHost: localhost\r\n{auth_hdr}\r\n"),
        )
        .await;
        assert!(mkcol.starts_with("HTTP/1.1 201"));

        let body = "Hello Coval WebDAV VFS!";
        let put = raw_http(
            addr,
            &format!(
                "PUT /Photos/hello.txt HTTP/1.1\r\nHost: localhost\r\n{auth_hdr}Content-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(put.starts_with("HTTP/1.1 201"));

        let propfind = raw_http(
            addr,
            &format!("PROPFIND /Photos HTTP/1.1\r\nHost: localhost\r\nDepth: 1\r\n{auth_hdr}\r\n"),
        )
        .await;
        assert!(propfind.starts_with("HTTP/1.1 207"));
        assert!(propfind.contains("hello.txt"));

        let range_get = raw_http(
            addr,
            &format!(
                "GET /Photos/hello.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=6-10\r\n{auth_hdr}\r\n"
            ),
        )
        .await;
        assert!(range_get.starts_with("HTTP/1.1 206"));
        assert!(range_get.ends_with("Coval"));

        let del = raw_http(
            addr,
            &format!("DELETE /Photos/hello.txt HTTP/1.1\r\nHost: localhost\r\n{auth_hdr}\r\n"),
        )
        .await;
        assert!(del.starts_with("HTTP/1.1 204"));

        server.shutdown();
        let _ = fs::remove_dir_all(&root);
    }
}
