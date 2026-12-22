//! HTTPS requests. HTTPS only, redirects included; certificates are checked by Windows.
use std::io::Read;
use std::time::Duration;

pub struct Reply {
    pub status: u16,
    pub body: Box<dyn Read + Send>,
}

impl Reply {
    /// The whole body as text, up to 20 MB.
    pub fn text(self) -> Result<String, String> {
        let mut b = vec![];
        self.body.take(20 << 20).read_to_end(&mut b).map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }
}

/// An HTTP error status is still a reply; `Err` means nothing came back.
#[cfg(windows)]
pub fn get(url: &str, accept: &str, timeout: Duration) -> Result<Reply, String> {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    let proxy = crate::win::system_proxy().and_then(|p| ureq::Proxy::new(&p).ok());
    let agent = ureq::Agent::config_builder()
        .https_only(true)
        .http_status_as_error(false)
        .proxy(proxy) // Windows' own setting, not a variable a program could change
        .timeout_connect(Some(timeout))
        .timeout_recv_response(Some(timeout))
        .timeout_per_read(Some(timeout)) // a connection that died mid-download must not hang forever
        .user_agent(format!("PCShield/{} (+https://github.com/{})", crate::VERSION, crate::REPO))
        .tls_config(TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build())
        .build()
        .new_agent();
    let r = agent.get(url).header("Accept", accept).call().map_err(|e| e.to_string())?;
    Ok(Reply { status: r.status().as_u16(), body: Box::new(r.into_body().into_reader()) })
}

#[cfg(not(windows))]
pub use testing::get;

#[cfg(not(windows))]
pub mod testing {
    use super::*;
    use crate::util::lock;
    use std::sync::Mutex;

    type Server = Box<dyn Fn(&str) -> Result<(u16, Vec<u8>), String> + Send>;
    static SERVER: Mutex<Option<Server>> = Mutex::new(None);

    pub fn serve(f: impl Fn(&str) -> Result<(u16, Vec<u8>), String> + Send + 'static) {
        *lock(&SERVER) = Some(Box::new(f));
    }

    pub fn get(url: &str, _accept: &str, _timeout: Duration) -> Result<Reply, String> {
        let (status, body) = lock(&SERVER).as_ref().ok_or("offline")?(url)?;
        Ok(Reply { status, body: Box::new(std::io::Cursor::new(body)) })
    }
}
