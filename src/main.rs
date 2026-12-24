#[cfg(test)]
mod tests;
use image::{imageops::FilterType, ImageFormat};

use actix_files::Files;
use actix_web::{
    get,
    http::StatusCode,
    middleware::{DefaultHeaders, Logger},
    web, App, HttpRequest, HttpResponse, HttpServer, Responder,
};
use bytes::Bytes;
use chrono::Utc;
use governor::{Quota, RateLimiter};
use std::collections::HashMap;
use std::fs;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use sysinfo::System;
use tokio::fs as tokio_fs;
use tokio::sync::Mutex;
use url::Url;

// Rate limiter configuration
const REQUESTS_PER_SECOND: u32 = 100;
const MEMORY_THRESHOLD_PERCENT: f32 = 90.0; // Memory usage threshold

// Usage counts for Prometheus. They are served on METRICS_ADDR, a separate
// port, because the public Cloudflare tunnel forwards only to the main one.
const METRICS_ADDR: &str = "0.0.0.0:9033";
// Referring domains are labels, so cap them to keep the series count bounded.
const MAX_REFERER_DOMAINS: usize = 100;

#[derive(Default)]
struct UsageMetrics {
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    serving_microseconds: AtomicU64,
    referers: std::sync::Mutex<HashMap<String, u64>>,
}

impl UsageMetrics {
    fn record(&self, referer_domain: Option<&str>, cached: bool, elapsed: Duration) {
        let counter = if cached {
            &self.cache_hits
        } else {
            &self.cache_misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        self.serving_microseconds
            .fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);

        let mut referers = self.referers.lock().unwrap();
        let domain = referer_domain.unwrap_or("direct");
        let key = if referers.contains_key(domain) || referers.len() < MAX_REFERER_DOMAINS {
            domain
        } else {
            "other"
        };
        *referers.entry(key.to_string()).or_insert(0) += 1;
    }

    // Prometheus text exposition format.
    fn render(&self) -> String {
        let mut out = String::from(
            "# HELP placedog_image_requests_total Images served, by whether the resized image came from the cache.\n\
             # TYPE placedog_image_requests_total counter\n",
        );
        out += &format!(
            "placedog_image_requests_total{{cache=\"hit\"}} {}\n\
             placedog_image_requests_total{{cache=\"miss\"}} {}\n",
            self.cache_hits.load(Ordering::Relaxed),
            self.cache_misses.load(Ordering::Relaxed)
        );
        out += &format!(
            "# HELP placedog_image_serving_seconds_total Time spent serving images.\n\
             # TYPE placedog_image_serving_seconds_total counter\n\
             placedog_image_serving_seconds_total {}\n",
            self.serving_microseconds.load(Ordering::Relaxed) as f64 / 1e6
        );
        out += "# HELP placedog_image_requests_by_referer_total Images served, by referring domain (\"direct\" when none, \"other\" past the first 100 domains).\n\
                # TYPE placedog_image_requests_by_referer_total counter\n";
        let referers = self.referers.lock().unwrap();
        let mut domains: Vec<_> = referers.iter().collect();
        domains.sort();
        for (domain, count) in domains {
            let label = domain.replace('\\', "\\\\").replace('"', "\\\"");
            out += &format!(
                "placedog_image_requests_by_referer_total{{referer=\"{label}\"}} {count}\n"
            );
        }
        out
    }
}

#[get("/metrics")]
async fn serve_metrics(usage: web::Data<UsageMetrics>) -> impl Responder {
    HttpResponse::Ok()
        .content_type("text/plain; version=0.0.4")
        .body(usage.render())
}

// Enhanced request logging structure
#[derive(Debug)]
struct RequestLogInfo {
    ip: String,
    user_agent: String,
    referer: Option<String>,
    referer_domain: Option<String>,
    accept_language: Option<String>,
    x_forwarded_for: Option<String>,
    x_real_ip: Option<String>,
    cf_connecting_ip: Option<String>, // Cloudflare
    method: String,
    uri: String,
    timestamp: String,
}

impl RequestLogInfo {
    fn from_request(req: &HttpRequest) -> Self {
        let connection_info = req.connection_info();
        let headers = req.headers();

        // Extract IP with fallback chain
        let ip = connection_info
            .realip_remote_addr()
            .or_else(|| headers.get("X-Real-IP").and_then(|v| v.to_str().ok()))
            .or_else(|| {
                headers
                    .get("CF-Connecting-IP")
                    .and_then(|v| v.to_str().ok())
            })
            .or_else(|| {
                headers
                    .get("X-Forwarded-For")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.split(',').next().unwrap_or("unknown"))
            })
            .unwrap_or("unknown")
            .to_string();

        // Extract referer and domain
        let referer = headers
            .get("Referer")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let referer_domain = if let Some(ref r) = referer {
            if let Ok(parsed_url) = Url::parse(r) {
                parsed_url.host_str().map(|host| host.to_string())
            } else {
                None
            }
        } else {
            None
        };

        RequestLogInfo {
            ip,
            user_agent: headers
                .get("User-Agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unknown")
                .to_string(),
            referer,
            referer_domain,
            accept_language: headers
                .get("Accept-Language")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string()),
            x_forwarded_for: headers
                .get("X-Forwarded-For")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string()),
            x_real_ip: headers
                .get("X-Real-IP")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string()),
            cf_connecting_ip: headers
                .get("CF-Connecting-IP")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string()),
            method: req.method().to_string(),
            uri: req.uri().to_string(),
            timestamp: Utc::now().to_rfc3339(),
        }
    }

    fn log_request(&self, additional_info: &str) {
        let referer_info = self
            .referer_domain
            .as_ref()
            .map(|d| format!(", Referer: {}", d))
            .unwrap_or_default();

        let language_info = self
            .accept_language
            .as_ref()
            .map(|l| format!(", Lang: {}", l.split(',').next().unwrap_or("unknown")))
            .unwrap_or_default();

        log::info!(
            "REQUEST [{}] {} {} from IP: {}{}{}{}",
            self.timestamp,
            self.method,
            self.uri,
            self.ip,
            referer_info,
            language_info,
            additional_info
        );

        // Log detailed referer information if available
        if let Some(ref referer) = self.referer {
            log::debug!(
                "REFERER_DETAILS IP: {}, Full Referer: {}, Domain: {}",
                self.ip,
                referer,
                self.referer_domain.as_deref().unwrap_or("unknown")
            );
        }

        // Log proxy/forwarding headers for debugging
        if self.x_forwarded_for.is_some()
            || self.x_real_ip.is_some()
            || self.cf_connecting_ip.is_some()
        {
            log::debug!(
                "PROXY_HEADERS IP: {}, X-Forwarded-For: {:?}, X-Real-IP: {:?}, CF-Connecting-IP: {:?}",
                self.ip,
                self.x_forwarded_for,
                self.x_real_ip,
                self.cf_connecting_ip
            );
        }
    }

    fn log_rate_limit(&self) {
        log::warn!(
            "RATE_LIMIT [{}] Too Many Requests from IP: {}, UA: {}, Referer: {}",
            self.timestamp,
            self.ip,
            self.user_agent,
            self.referer_domain.as_deref().unwrap_or("unknown")
        );
    }

    fn log_error(&self, error_type: &str, details: &str) {
        log::error!(
            "ERROR [{}] {} from IP: {}, UA: {}, Referer: {}, Details: {}",
            self.timestamp,
            error_type,
            self.ip,
            self.user_agent,
            self.referer_domain.as_deref().unwrap_or("unknown"),
            details
        );
    }
}

// CodeQL alert #2 flagged CSP/frame protection disabled on the old
// Express+Helmet server; that server's gone (replaced by this one), which
// had no equivalent headers at all. /{w}/{h} is meant to be hotlinked as
// <img> from other sites, which CSP/X-Frame don't restrict — only framing
// the HTML page itself.
fn security_headers() -> DefaultHeaders {
    DefaultHeaders::new()
        .add(("X-Content-Type-Options", "nosniff"))
        .add(("X-Frame-Options", "DENY"))
        .add(("Referrer-Policy", "strict-origin-when-cross-origin"))
        .add((
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; \
             script-src 'self'; connect-src 'self'; \
             img-src 'self'; style-src 'self'",
        ))
}

struct RateLimitingMiddleware {
    limiter: Arc<
        RateLimiter<
            governor::state::NotKeyed,
            governor::state::InMemoryState,
            governor::clock::DefaultClock,
        >,
    >,
}

impl RateLimitingMiddleware {
    fn new() -> Self {
        let quota = Quota::per_second(NonZeroU32::new(REQUESTS_PER_SECOND).unwrap());
        let limiter = Arc::new(RateLimiter::direct(quota));
        RateLimitingMiddleware { limiter }
    }
}

// System monitoring struct
struct SystemMonitor {
    sys: Mutex<System>,
    last_update: Mutex<std::time::Instant>,
}

impl SystemMonitor {
    fn new() -> Self {
        SystemMonitor {
            sys: Mutex::new(System::new_all()),
            last_update: Mutex::new(std::time::Instant::now()),
        }
    }

    async fn get_health_metrics(&self) -> serde_json::Value {
        let mut sys = self.sys.lock().await;
        let mut last_update = self.last_update.lock().await;

        // Only refresh every second to avoid excessive CPU usage
        if last_update.elapsed() >= Duration::from_secs(1) {
            sys.refresh_all();
            *last_update = std::time::Instant::now();
        }

        let total_memory = sys.total_memory();
        let used_memory = sys.used_memory();
        let memory_usage_percent = (used_memory as f32 / total_memory as f32) * 100.0;

        serde_json::json!({
            "status": if memory_usage_percent < MEMORY_THRESHOLD_PERCENT { "healthy" } else { "unhealthy" },
            "timestamp": Utc::now().to_rfc3339(),
            "metrics": {
                "memory_usage_percent": memory_usage_percent,
                "total_memory_kb": total_memory,
                "used_memory_kb": used_memory,
                "cpu_usage_percent": sys.global_cpu_info().cpu_usage(),
            }
        })
    }
}

#[get("/{width}/{height}")]
async fn resize_image(
    req: HttpRequest,
    path: web::Path<(u32, u32)>,
    image_count: web::Data<u32>,
    rate_limiter: web::Data<RateLimitingMiddleware>,
    usage: web::Data<UsageMetrics>,
) -> impl Responder {
    let request_log_info = RequestLogInfo::from_request(&req);
    request_log_info.log_request("Initial request");

    // Apply rate limiting
    if rate_limiter.limiter.check().is_err() {
        request_log_info.log_rate_limit();
        return HttpResponse::TooManyRequests().json(serde_json::json!({
            "error": "Too many requests",
            "retry_after": "1 second"
        }));
    }

    let start_time = Instant::now();
    let (width, height) = path.into_inner();

    // Validate image dimensions
    if width == 0 || height == 0 || width > 3000 || height > 3000 {
        request_log_info.log_error("Invalid image dimensions", &format!("{}x{}", width, height));
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid image dimensions",
            "message": "Width and height must be between 1 and 3000 pixels",
            "requested": {
                "width": width,
                "height": height
            }
        }));
    }

    request_log_info.log_request("Image dimensions validated");

    // Get a random image from the images directory
    let random_num = (rand::random::<u32>() % **image_count) + 1;
    let cache_path = format!("./.cache/{}/{}/{}", random_num, width, height);
    let image_path = format!("./images/{}.jpeg", random_num);

    request_log_info.log_request(&format!(
        "Selected image {} from {} available images",
        random_num, **image_count
    ));

    // Check if cached version exists
    if let Ok(cached_data) = tokio_fs::read(&cache_path).await {
        let elapsed = start_time.elapsed();
        let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
        request_log_info.log_request(&format!("Serving cached image (took {:.2}ms)", elapsed_ms));

        usage.record(request_log_info.referer_domain.as_deref(), true, elapsed);

        return HttpResponse::Ok()
            .content_type("image/png")
            .body(Bytes::from(cached_data));
    }

    // Read and process the image
    match tokio_fs::read(&image_path).await {
        Ok(image_data) => {
            // Use rayon to process the image in a separate thread pool
            match web::block(move || {
                let img = image::load_from_memory(&image_data)
                    .map_err(|e| format!("Failed to load image: {}", e))?;
                let mut buf = std::io::Cursor::new(Vec::new());
                img.resize_exact(width, height, FilterType::Triangle)
                    .write_to(&mut buf, ImageFormat::Png)
                    .map_err(|e| format!("Failed to encode image: {}", e))?;
                Ok::<Vec<u8>, String>(buf.into_inner())
            })
            .await
            {
                Ok(Ok(buf)) => {
                    let body = Bytes::from(buf);
                    // Create cache directory structure if it doesn't exist
                    let cache_dir = format!("./.cache/{}/{}", random_num, width);
                    if let Err(e) = tokio_fs::create_dir_all(&cache_dir).await {
                        request_log_info
                            .log_error("Failed to create cache directory", &e.to_string());
                    } else {
                        let cache_path_clone = cache_path.clone();
                        let cached_body = body.clone();
                        tokio::spawn(async move {
                            if let Err(e) = store_cached(
                                &cache_path_clone,
                                &cached_body,
                                &CACHE_BYTES,
                                MAX_CACHE_BYTES,
                            )
                            .await
                            {
                                log::error!(
                                    "Failed to write cache file {}: {}",
                                    cache_path_clone,
                                    e
                                );
                            }
                        });
                    }

                    let elapsed = start_time.elapsed();
                    let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
                    request_log_info.log_request(&format!(
                        "Successfully served fresh image (took {:.2}ms)",
                        elapsed_ms
                    ));

                    usage.record(request_log_info.referer_domain.as_deref(), false, elapsed);

                    HttpResponse::Ok().content_type("image/png").body(body)
                }
                Ok(Err(e)) => {
                    request_log_info.log_error("Failed to process image", &e.to_string());
                    HttpResponse::InternalServerError().body("Failed to process image")
                }
                Err(e) => {
                    request_log_info
                        .log_error("Thread pool/image processing panic", &e.to_string());
                    HttpResponse::InternalServerError().body("Failed to process image")
                }
            }
        }
        Err(e) => {
            request_log_info.log_error("Failed to read image file", &e.to_string());
            HttpResponse::NotFound().body("Image not found")
        }
    }
}

#[get("/health")]
async fn health_check(req: HttpRequest, monitor: web::Data<SystemMonitor>) -> impl Responder {
    let request_log_info = RequestLogInfo::from_request(&req);
    request_log_info.log_request("Health check request");

    let health_data = monitor.get_health_metrics().await;
    let status = if health_data["status"] == "healthy" {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    request_log_info.log_request("Health check response");

    HttpResponse::build(status).json(health_data)
}

// ponytail: 1 GiB ceiling on cached bytes, counted since startup; a duplicate
// concurrent miss counts twice. Add eviction if the cache should rotate.
const MAX_CACHE_BYTES: u64 = 1 << 30;
static CACHE_BYTES: AtomicU64 = AtomicU64::new(0);

// Writes to a temporary file in the same directory, then renames it, so a
// reader sees the whole file or none of it.
async fn store_cached(
    path: &str,
    data: &[u8],
    used: &AtomicU64,
    max: u64,
) -> std::io::Result<bool> {
    let size = data.len() as u64;
    if used.fetch_add(size, Ordering::Relaxed) + size > max {
        used.fetch_sub(size, Ordering::Relaxed);
        return Ok(false);
    }
    let temp_path = format!("{}.{}.tmp", path, rand::random::<u64>());
    let stored = match tokio_fs::write(&temp_path, data).await {
        Ok(()) => tokio_fs::rename(&temp_path, path).await,
        Err(e) => Err(e),
    };
    if let Err(e) = stored {
        used.fetch_sub(size, Ordering::Relaxed);
        let _ = tokio_fs::remove_file(&temp_path).await;
        return Err(e);
    }
    Ok(true)
}

fn directory_bytes(dir: &std::path::Path) -> u64 {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| match entry.metadata() {
            Ok(meta) if meta.is_dir() => directory_bytes(&entry.path()),
            Ok(meta) => meta.len(),
            Err(_) => 0,
        })
        .sum()
}

// Count the number of JPEG files in the images directory
fn count_images(dir: &str) -> u32 {
    fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .path()
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .map(|ext| {
                            ext.eq_ignore_ascii_case("jpeg") || ext.eq_ignore_ascii_case("jpg")
                        })
                        .unwrap_or(false)
                })
                .count() as u32
        })
        .unwrap_or(0)
}

fn configure_app(
    cfg: &mut web::ServiceConfig,
    image_count: u32,
    system_monitor: web::Data<SystemMonitor>,
    rate_limiter: web::Data<RateLimitingMiddleware>,
    usage: web::Data<UsageMetrics>,
) {
    cfg.app_data(web::Data::new(image_count))
        .app_data(system_monitor)
        .app_data(rate_limiter)
        .app_data(usage)
        .service(resize_image)
        .service(health_check)
        .service(Files::new("/", "./static").index_file("index.html"));
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Initialize logger with debug level
    std::env::set_var("RUST_LOG", "debug");
    env_logger::init();

    // Create cache directory if it doesn't exist
    if fs::create_dir_all("./.cache").is_err() {
        log::error!("Warning: Failed to create cache directory");
    }

    CACHE_BYTES.store(directory_bytes("./.cache".as_ref()), Ordering::Relaxed);

    let addr = "0.0.0.0:8033";
    let system_monitor = web::Data::new(SystemMonitor::new());
    let rate_limiter = web::Data::new(RateLimitingMiddleware::new());
    let usage = web::Data::new(UsageMetrics::default());

    let image_count = count_images("./images");

    log::info!("Found {} images in the images directory", image_count);
    log::info!("Starting server at http://{}", addr);
    log::info!("Routes:");
    log::info!("  - GET /{{width}}/{{height}} - Resize images dynamically");
    log::info!("  - GET /health - Health check endpoint");
    log::info!("  - GET /* - Serve static files from ./static");
    log::info!("Serving usage metrics at http://{}/metrics", METRICS_ADDR);

    let app_usage = usage.clone();
    let site = HttpServer::new(move || {
        let (monitor, limiter, usage) = (
            system_monitor.clone(),
            rate_limiter.clone(),
            app_usage.clone(),
        );
        App::new()
            .configure(move |cfg| configure_app(cfg, image_count, monitor, limiter, usage))
            .wrap(Logger::default()) // Wrap the app with the logger middleware
            .wrap(security_headers())
    })
    .bind(addr)?
    .run();

    let metrics_server =
        HttpServer::new(move || App::new().app_data(usage.clone()).service(serve_metrics))
            .workers(1)
            .bind(METRICS_ADDR)?
            .run();

    futures::future::try_join(site, metrics_server).await?;
    Ok(())
}
