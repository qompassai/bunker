//! Object storage backends (local filesystem and S3). Stored
//! objects are addressed by `RemoteFile` descriptors kept in the
//! database; chunk and artifact keys follow the reference layout.

use std::path::PathBuf;

use anyhow::{anyhow, Result};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{S3StorageConfig, StorageConfig};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RemoteFile {
    Local {
        name: String,
    },
    S3 {
        region: String,
        bucket: String,
        key: String,
    },
    Http {
        url: String,
    },
}

impl RemoteFile {
    pub fn id(&self) -> String {
        match self {
            Self::Local { name } => format!("local:{name}"),
            Self::S3 {
                region,
                bucket,
                key,
            } => format!("s3:{region}/{bucket}/{key}"),
            Self::Http { url } => format!("http:{url}"),
        }
    }

    /// The backend-local name/key of this file.
    pub fn name(&self) -> String {
        match self {
            Self::Local { name } => name.clone(),
            Self::S3 { key, .. } => key.clone(),
            Self::Http { url } => url.clone(),
        }
    }
}

pub fn artifact_key(cache_id: i64, sha256_hex: &str) -> String {
    format!("artifact/{cache_id}/{}/{sha256_hex}", &sha256_hex[..2])
}

pub fn artifact_upload_key(upload_id: i64) -> String {
    format!("artifact-upload/{upload_id}")
}

pub enum Download {
    Url(String),
    Bytes(Bytes),
}

pub enum Storage {
    Local(LocalStorage),
    S3(S3Storage),
}

impl Storage {
    pub async fn new(config: &StorageConfig) -> Result<Self> {
        match config {
            StorageConfig::Local(local) => {
                Ok(Self::Local(LocalStorage::init(local.path.clone()).await?))
            }
            StorageConfig::S3(s3) => Ok(Self::S3(S3Storage::new(s3.clone()))),
        }
    }

    pub fn new_chunk_file(&self) -> RemoteFile {
        let name = format!("{}.chunk", uuid::Uuid::new_v4());
        match self {
            Self::Local(_) => RemoteFile::Local { name },
            Self::S3(s3) => RemoteFile::S3 {
                region: s3.config.region.clone(),
                bucket: s3.config.bucket.clone(),
                key: name,
            },
        }
    }

    pub fn artifact_file(&self, cache_id: i64, sha256_hex: &str) -> RemoteFile {
        let key = artifact_key(cache_id, sha256_hex);
        match self {
            Self::Local(_) => RemoteFile::Local { name: key },
            Self::S3(s3) => RemoteFile::S3 {
                region: s3.config.region.clone(),
                bucket: s3.config.bucket.clone(),
                key,
            },
        }
    }

    pub fn artifact_upload_file(&self, upload_id: i64) -> RemoteFile {
        let key = artifact_upload_key(upload_id);
        match self {
            Self::Local(_) => RemoteFile::Local { name: key },
            Self::S3(s3) => RemoteFile::S3 {
                region: s3.config.region.clone(),
                bucket: s3.config.bucket.clone(),
                key,
            },
        }
    }

    pub async fn upload(&self, remote: &RemoteFile, data: Bytes) -> Result<()> {
        match self {
            Self::Local(s) => s.upload(&remote.name(), data).await,
            Self::S3(s) => s.upload(&remote.name(), data).await,
        }
    }

    pub async fn download(&self, remote: &RemoteFile, prefer_stream: bool) -> Result<Download> {
        match self {
            Self::Local(s) => Ok(Download::Bytes(s.download(&remote.name()).await?)),
            Self::S3(s) => s.download(&remote.name(), prefer_stream).await,
        }
    }

    pub async fn download_range(
        &self,
        remote: &RemoteFile,
        offset: u64,
        length: u64,
    ) -> Result<Bytes> {
        match self {
            Self::Local(s) => s.download_range(&remote.name(), offset, length).await,
            Self::S3(s) => s.download_range(&remote.name(), offset, length).await,
        }
    }

    pub async fn delete(&self, remote: &RemoteFile) -> Result<()> {
        match self {
            Self::Local(s) => s.delete(&remote.name()).await,
            Self::S3(s) => s.delete(&remote.name()).await,
        }
    }

    pub async fn delete_if_present(&self, remote: &RemoteFile) -> Result<bool> {
        match self.delete(remote).await {
            Ok(()) => Ok(true),
            Err(e) => match self.download_range(remote, 0, 1).await {
                Ok(_) => Err(e),
                Err(_) => Ok(false),
            },
        }
    }
}

// ---- Local -----------------------------------------------------------

pub struct LocalStorage {
    root: PathBuf,
}

impl LocalStorage {
    async fn init(root: PathBuf) -> Result<Self> {
        tokio::fs::create_dir_all(&root).await?;
        let version_path = root.join("VERSION");
        let version: u32 = match tokio::fs::read_to_string(&version_path).await {
            Ok(s) => s.trim().parse().unwrap_or(0),
            Err(_) => 0,
        };
        let storage = Self { root };
        if version == 0 {
            // Migrate flat files into their shard directories.
            let mut entries = tokio::fs::read_dir(&storage.root).await?;
            while let Some(entry) = entries.next_entry().await? {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == "VERSION" || !entry.file_type().await?.is_file() {
                    continue;
                }
                let from = entry.path();
                let to = storage.get_path(&name);
                if let Some(parent) = to.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::rename(&from, &to).await?;
            }
            tokio::fs::write(&version_path, "1").await?;
        }
        Ok(storage)
    }

    fn get_path(&self, name: &str) -> PathBuf {
        if name.len() < 2 {
            self.root.join(name)
        } else {
            self.root.join(&name[0..1]).join(&name[0..2]).join(name)
        }
    }

    async fn upload(&self, name: &str, data: Bytes) -> Result<()> {
        let path = self.get_path(name);
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&path, &data).await?;
        Ok(())
    }

    async fn download(&self, name: &str) -> Result<Bytes> {
        Ok(Bytes::from(tokio::fs::read(self.get_path(name)).await?))
    }

    async fn download_range(&self, name: &str, offset: u64, length: u64) -> Result<Bytes> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        if length == 0 {
            return Ok(Bytes::new());
        }
        let mut file = tokio::fs::File::open(self.get_path(name)).await?;
        let file_len = file.metadata().await?.len();
        if offset > file_len {
            return Err(anyhow!("Offset is larger than file size"));
        }
        if offset == file_len {
            return Ok(Bytes::new());
        }
        file.seek(std::io::SeekFrom::Start(offset)).await?;
        let mut buf = vec![0u8; length.min(file_len - offset) as usize];
        file.read_exact(&mut buf).await?;
        Ok(Bytes::from(buf))
    }

    async fn delete(&self, name: &str) -> Result<()> {
        tokio::fs::remove_file(self.get_path(name)).await?;
        Ok(())
    }
}

// ---- S3 ---------------------------------------------------------------

pub struct S3Storage {
    config: S3StorageConfig,
    client: reqwest::Client,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner_hash);
    outer.finalize().to_vec()
}

fn signing_key(secret: &str, date: &str, region: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    hmac_sha256(&k_service, b"aws4_request")
}

impl S3Storage {
    fn new(config: S3StorageConfig) -> Self {
        Self {
            config,
            client: reqwest::Client::new(),
        }
    }

    fn credentials(&self) -> Option<(String, String)> {
        if let Some(c) = &self.config.credentials {
            return Some((c.access_key_id.clone(), c.secret_access_key.clone()));
        }
        match (
            std::env::var("AWS_ACCESS_KEY_ID"),
            std::env::var("AWS_SECRET_ACCESS_KEY"),
        ) {
            (Ok(a), Ok(s)) if !a.is_empty() => Some((a, s)),
            _ => None,
        }
    }

    fn base_url(&self) -> String {
        match &self.config.endpoint {
            Some(endpoint) => format!("{}/{}", endpoint.trim_end_matches('/'), self.config.bucket),
            None => format!(
                "https://{}.s3.{}.amazonaws.com",
                self.config.bucket, self.config.region
            ),
        }
    }

    fn object_url(&self, key: &str) -> String {
        format!("{}/{}", self.base_url(), key)
    }

    /// Builds a signed request; payload hash is the hash of `payload`
    /// (empty slice for bodiless requests).
    fn sign(
        &self,
        req: reqwest::RequestBuilder,
        method: &str,
        url: &reqwest::Url,
        payload: &[u8],
        extra_headers: &[(String, String)],
    ) -> reqwest::RequestBuilder {
        let Some((access, secret)) = self.credentials() else {
            return req;
        };
        let now = chrono::Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date = now.format("%Y%m%d").to_string();
        let payload_hash = hex::encode(Sha256::digest(payload));
        let host = url
            .host_str()
            .map(|h| {
                if let Some(port) = url.port() {
                    format!("{h}:{port}")
                } else {
                    h.to_string()
                }
            })
            .unwrap_or_default();
        let mut signed: Vec<(String, String)> = vec![
            ("host".into(), host),
            ("x-amz-content-sha256".into(), payload_hash.clone()),
            ("x-amz-date".into(), amz_date.clone()),
        ];
        for (k, v) in extra_headers {
            signed.push((k.to_lowercase(), v.clone()));
        }
        signed.sort();
        let canonical_headers = signed
            .iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect::<String>();
        let signed_headers = signed
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let canonical = format!(
            "{method}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
            url.path(),
            url.query().unwrap_or("")
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.config.region);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
        let signature = hex::encode(hmac_sha256(
            &signing_key(&secret, &date, &self.config.region),
            to_sign.as_bytes(),
        ));
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
        );
        let mut req = req
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .header("Authorization", authorization);
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }
        req
    }

    async fn upload(&self, key: &str, data: Bytes) -> Result<()> {
        let url = reqwest::Url::parse(&self.object_url(key))?;
        let req = self.client.put(url.clone()).body(data.clone());
        let req = self.sign(req, "PUT", &url, &data, &[]);
        let res = req.send().await?;
        if !res.status().is_success() {
            return Err(anyhow!("S3 upload failed: HTTP {}", res.status()));
        }
        Ok(())
    }

    async fn download(&self, key: &str, prefer_stream: bool) -> Result<Download> {
        if !prefer_stream {
            if let Some(url) = self.presigned_url(key) {
                return Ok(Download::Url(url));
            }
        }
        let url = reqwest::Url::parse(&self.object_url(key))?;
        let req = self.sign(self.client.get(url.clone()), "GET", &url, &[], &[]);
        let res = req.send().await?;
        if !res.status().is_success() {
            return Err(anyhow!("S3 download failed: HTTP {}", res.status()));
        }
        Ok(Download::Bytes(res.bytes().await?))
    }

    async fn download_range(&self, key: &str, offset: u64, length: u64) -> Result<Bytes> {
        if length == 0 {
            return Ok(Bytes::new());
        }
        let url = reqwest::Url::parse(&self.object_url(key))?;
        let range = format!("bytes={}-{}", offset, offset + length - 1);
        let req = self.sign(
            self.client.get(url.clone()),
            "GET",
            &url,
            &[],
            &[("range".into(), range)],
        );
        let res = req.send().await?;
        if !res.status().is_success() {
            return Err(anyhow!("S3 range download failed: HTTP {}", res.status()));
        }
        Ok(res.bytes().await?)
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let url = reqwest::Url::parse(&self.object_url(key))?;
        let req = self.sign(self.client.delete(url.clone()), "DELETE", &url, &[], &[]);
        let res = req.send().await?;
        if !res.status().is_success() {
            return Err(anyhow!("S3 delete failed: HTTP {}", res.status()));
        }
        Ok(())
    }

    fn presigned_url(&self, key: &str) -> Option<String> {
        let (access, secret) = self.credentials()?;
        let now = chrono::Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date = now.format("%Y%m%d").to_string();
        let scope = format!("{date}/{}/s3/aws4_request", self.config.region);
        let url = reqwest::Url::parse(&self.object_url(key)).ok()?;
        let host = url.host_str()?.to_string();
        let host = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        let query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}%2F{}&X-Amz-Date={}&X-Amz-Expires=3600&X-Amz-SignedHeaders=host",
            access,
            scope.replace('/', "%2F"),
            amz_date
        );
        let canonical = format!(
            "GET\n{}\n{query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD",
            url.path()
        );
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
        let signature = hex::encode(hmac_sha256(
            &signing_key(&secret, &date, &self.config.region),
            to_sign.as_bytes(),
        ));
        Some(format!(
            "{}?{}&X-Amz-Signature={}",
            self.object_url(key),
            query,
            signature
        ))
    }
}
