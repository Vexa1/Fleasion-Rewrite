//! What happened on one intercepted connection after its TLS handshake.
//!
//! Roblox closes a connection right after a handshake it rejected, which looks
//! exactly like an idle peer from the proxy's side. Wrapping the client-facing
//! stream records the plaintext bytes it sent, whether its side ended with
//! `close_notify`, a TLS alert or a bare TCP close, and lets the server log a
//! summary when the connection finishes.
//!
//! Only the client-facing stream is wrapped: the upstream connection is always
//! closed by the proxy, so its counters would say nothing.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use http::Request;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::diag;

/// How the client's side of a connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ending {
    /// The client sent a TLS `close_notify`, the orderly way to stop.
    CloseNotify,
    /// TCP ended or was reset without a `close_notify`.
    Eof,
    /// The client sent a TLS alert; the value is its registry name
    /// (`bad_certificate`, `unknown_ca`, `certificate_unknown`, …).
    Alert(String),
    /// Any other read or write failure, with its description.
    Failure(String),
}

impl Ending {
    /// One clause for a log line.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::CloseNotify => "the client sent TLS close_notify".to_owned(),
            Self::Eof => "the client closed TCP without TLS close_notify".to_owned(),
            Self::Alert(name) => format!("the client sent TLS alert {name}"),
            Self::Failure(reason) => format!("the client side failed: {reason}"),
        }
    }

    /// Whether this is a failure rather than a shutdown.
    #[must_use]
    pub fn is_error(&self) -> bool {
        !matches!(self, Self::CloseNotify)
    }
}

/// Classify an I/O error from a TLS stream.
///
/// rustls reports a received alert as the inner error of the I/O error and an
/// unclean shutdown as `UnexpectedEof`, so both are named here instead of being
/// flattened into one string.
#[must_use]
pub fn classify(error: &io::Error) -> Ending {
    if let Some(alert) = diag::alert_name_from_error(error) {
        return Ending::Alert(alert);
    }
    if error.kind() == io::ErrorKind::UnexpectedEof {
        return Ending::Eof;
    }
    Ending::Failure(diag::describe_tls_failure(error))
}

#[derive(Debug, Default)]
struct Inner {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    /// First observed ending; later ones are ignored.
    ending: Mutex<Option<Ending>>,
}

/// Byte counters and the first client-side ending of one connection.
#[derive(Debug, Clone, Default)]
pub struct Session {
    inner: Arc<Inner>,
}

impl Session {
    /// An empty session with no ending recorded.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Plaintext bytes read from the client.
    #[must_use]
    pub fn bytes_in(&self) -> u64 {
        self.inner.bytes_in.load(Ordering::Relaxed)
    }

    /// Plaintext bytes written to the client.
    #[must_use]
    pub fn bytes_out(&self) -> u64 {
        self.inner.bytes_out.load(Ordering::Relaxed)
    }

    /// How the client's side ended, when it did.
    #[must_use]
    pub fn ending(&self) -> Option<Ending> {
        match self.inner.ending.lock() {
            Ok(ending) => ending.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn add_in(&self, bytes: u64) {
        if bytes > 0 {
            self.inner.bytes_in.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn add_out(&self, bytes: u64) {
        if bytes > 0 {
            self.inner.bytes_out.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn note(&self, ending: Ending) {
        let mut slot = match self.inner.ending.lock() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        };
        if slot.is_none() {
            *slot = Some(ending);
        }
    }
}

/// A stream that counts its bytes and records how the peer ended its side.
#[derive(Debug)]
pub struct ObservedStream<S> {
    inner: S,
    session: Session,
}

impl<S> ObservedStream<S> {
    /// Wrap one client-facing stream.
    pub fn new(inner: S, session: Session) -> Self {
        Self { inner, session }
    }

    /// The counters this stream updates.
    #[must_use]
    pub fn session(&self) -> &Session {
        &self.session
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObservedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        match &result {
            Poll::Ready(Ok(())) => {
                let read = buf.filled().len().saturating_sub(before);
                this.session.add_in(read as u64);
                if read == 0 {
                    // rustls only reports a clean read end after close_notify.
                    this.session.note(Ending::CloseNotify);
                }
            }
            Poll::Ready(Err(error)) => this.session.note(classify(error)),
            Poll::Pending => {}
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        match &result {
            Poll::Ready(Ok(written)) => this.session.add_out(*written as u64),
            Poll::Ready(Err(error)) => this.session.note(classify(error)),
            Poll::Pending => {}
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        if let Poll::Ready(Err(error)) = &result {
            this.session.note(classify(error));
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_shutdown(cx);
        if let Poll::Ready(Err(error)) = &result {
            this.session.note(classify(error));
        }
        result
    }
}

/// Remember the head of the first request on a connection, once.
///
/// Later requests on the same keep-alive connection leave it untouched, so the
/// log shows what the client led with.
pub fn note_first_request<B>(slot: &Arc<Mutex<Option<String>>>, request: &Request<B>) {
    let mut slot = match slot.lock() {
        Ok(slot) => slot,
        Err(poisoned) => poisoned.into_inner(),
    };
    if slot.is_some() {
        return;
    }
    *slot = Some(diag::request_head(
        request.method(),
        request.uri(),
        request.version(),
        request.headers(),
    ));
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::ErrorKind;

    use bytes::Bytes;
    use http::Method;
    use rustls::AlertDescription;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// A stream that replays scripted reads and accepts every write.
    struct Scripted {
        reads: VecDeque<io::Result<Vec<u8>>>,
        write_error: Option<ErrorKind>,
        written: usize,
    }

    impl Scripted {
        fn new(reads: Vec<io::Result<Vec<u8>>>) -> Self {
            Self {
                reads: reads.into(),
                write_error: None,
                written: 0,
            }
        }

        fn failing_write(kind: ErrorKind) -> Self {
            Self {
                reads: VecDeque::new(),
                write_error: Some(kind),
                written: 0,
            }
        }
    }

    impl AsyncRead for Scripted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.reads.pop_front() {
                Some(Ok(bytes)) => {
                    buf.put_slice(&bytes);
                    Poll::Ready(Ok(()))
                }
                Some(Err(error)) => Poll::Ready(Err(error)),
                None => Poll::Ready(Ok(())),
            }
        }
    }

    impl AsyncWrite for Scripted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if let Some(kind) = self.write_error {
                return Poll::Ready(Err(io::Error::from(kind)));
            }
            self.written += buf.len();
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn read_once<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<usize> {
        let mut buffer = [0_u8; 64];
        stream.read(&mut buffer).await
    }

    #[tokio::test]
    async fn bytes_are_counted_in_both_directions() {
        let session = Session::new();
        let mut stream = ObservedStream::new(
            Scripted::new(vec![Ok(b"GET / HTTP/1.1\r\n".to_vec()), Ok(Vec::new())]),
            session.clone(),
        );
        assert_eq!(read_once(&mut stream).await.expect("read"), 16);
        assert_eq!(session.bytes_in(), 16);
        assert_eq!(session.bytes_out(), 0);
        assert_eq!(session.ending(), None);

        stream
            .write_all(b"HTTP/1.1 200 OK\r\n")
            .await
            .expect("write");
        assert_eq!(session.bytes_out(), 17);
        assert_eq!(session.ending(), None, "writes are not an ending");
    }

    #[tokio::test]
    async fn close_notify_is_recognised_as_a_clean_shutdown() {
        let session = Session::new();
        let mut stream = ObservedStream::new(Scripted::new(vec![Ok(Vec::new())]), session.clone());
        assert_eq!(read_once(&mut stream).await.expect("read"), 0);
        assert_eq!(session.ending(), Some(Ending::CloseNotify));
        assert!(!session.ending().expect("ending").is_error());
        assert!(session
            .ending()
            .expect("ending")
            .describe()
            .contains("close_notify"));
    }

    #[tokio::test]
    async fn an_unclean_tcp_close_is_named_as_eof() {
        let session = Session::new();
        let mut stream = ObservedStream::new(
            Scripted::new(vec![Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "peer closed connection without sending TLS close_notify",
            ))]),
            session.clone(),
        );
        assert!(read_once(&mut stream).await.is_err());
        let ending = session.ending().expect("ending");
        assert_eq!(ending, Ending::Eof);
        assert!(ending.is_error());
        assert!(ending.describe().contains("without TLS close_notify"));
    }

    #[tokio::test]
    async fn tls_alerts_keep_their_registry_name() {
        let session = Session::new();
        let mut stream = ObservedStream::new(
            Scripted::new(vec![Err(io::Error::new(
                ErrorKind::InvalidData,
                rustls::Error::AlertReceived(AlertDescription::BadCertificate),
            ))]),
            session.clone(),
        );
        assert!(read_once(&mut stream).await.is_err());
        assert_eq!(
            session.ending(),
            Some(Ending::Alert("bad_certificate".to_owned()))
        );
        assert!(session
            .ending()
            .expect("ending")
            .describe()
            .contains("TLS alert bad_certificate"));
    }

    #[tokio::test]
    async fn a_failed_write_also_ends_the_session() {
        let session = Session::new();
        let mut stream = ObservedStream::new(
            Scripted::failing_write(ErrorKind::BrokenPipe),
            session.clone(),
        );
        assert!(stream.write_all(b"x").await.is_err());
        let ending = session.ending().expect("ending");
        assert!(matches!(ending, Ending::Failure(_)), "got {ending:?}");
        assert!(ending.is_error());
    }

    #[tokio::test]
    async fn the_first_ending_wins() {
        let session = Session::new();
        session.note(Ending::Alert("unknown_ca".to_owned()));
        session.note(Ending::CloseNotify);
        assert_eq!(
            session.ending(),
            Some(Ending::Alert("unknown_ca".to_owned()))
        );
    }

    #[test]
    fn the_first_request_head_is_kept_once() {
        let slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let first = Request::builder()
            .method(Method::GET)
            .uri("/v2/settings?token=abc")
            .header("cookie", ".ROBLOSECURITY=secret")
            .header("accept-encoding", "gzip")
            .body(Bytes::new())
            .expect("request");
        note_first_request(&slot, &first);
        let second = Request::builder()
            .method(Method::GET)
            .uri("/v2/other")
            .body(Bytes::new())
            .expect("request");
        note_first_request(&slot, &second);

        let head = slot.lock().expect("slot").clone().expect("head");
        assert!(
            head.starts_with("GET /v2/settings?<redacted> "),
            "got {head}"
        );
        assert!(head.contains("<redacted>"), "secrets are replaced: {head}");
        assert!(!head.contains("secret"), "the cookie value leaked: {head}");
        assert!(
            !head.contains("/v2/other"),
            "the first request is kept: {head}"
        );
    }
}
