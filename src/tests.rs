use super::*;
use actix_web::{http::header, test, HttpResponse};
use std::path::PathBuf;

#[actix_web::test]
async fn security_headers_are_set() {
    let app = test::init_service(
        App::new()
            .wrap(security_headers())
            .route("/", web::get().to(|| async { HttpResponse::Ok().finish() })),
    )
    .await;
    let response = test::call_service(&app, test::TestRequest::get().uri("/").to_request()).await;
    assert_eq!(response.headers().get("X-Frame-Options").unwrap(), "DENY");
    assert!(response
        .headers()
        .get("Content-Security-Policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));
}

// Reserve a new cache directory so tests never overwrite existing cached images.
struct TestCache(PathBuf);

impl Drop for TestCache {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[actix_web::test]
async fn fresh_and_cached_images_have_matching_content_types() {
    fs::create_dir_all(".cache/1").unwrap();
    let (width, cache) = (1..=3000)
        .find_map(|width| {
            let path = PathBuf::from(format!(".cache/1/{width}"));
            fs::create_dir(&path).ok().map(|_| (width, TestCache(path)))
        })
        .expect("a free cache directory for the test");
    let height = 2;
    let cache_path = cache.0.join(format!("{height}.jpg"));
    let usage = web::Data::new(UsageMetrics::default());
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(1u32))
            .app_data(web::Data::new(RateLimitingMiddleware::new()))
            .app_data(usage.clone())
            .app_data(web::Data::new(tokio::sync::Semaphore::new(4)))
            .service(resize_image),
    )
    .await;

    let uri = format!("/{width}/{height}");
    let mut fresh_body = None;
    for cached in [false, true] {
        assert_eq!(cache_path.exists(), cached);
        let response =
            test::call_service(&app, test::TestRequest::get().uri(&uri).to_request()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/jpeg"
        );
        let body = test::read_body(response).await;
        assert!(body.starts_with(b"\xff\xd8\xff"));
        let decoded = image::load_from_memory(&body).unwrap();
        assert_eq!((decoded.width(), decoded.height()), (width, height));

        if let Some(ref fresh) = fresh_body {
            assert_eq!(&body, fresh);
        } else {
            // Cache writes run in a background task; wait for the complete file.
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if tokio_fs::read(&cache_path).await.ok().as_deref() == Some(body.as_ref()) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("fresh image was cached");
            fresh_body = Some(body);
        }
    }
    let counts = usage.render();
    assert!(counts.contains("placedog_image_requests_total{cache=\"hit\"} 1\n"));
    assert!(counts.contains("placedog_image_requests_total{cache=\"miss\"} 1\n"));
    assert!(counts.contains("placedog_image_requests_by_referer_total{referer=\"direct\"} 2\n"));
}

fn test_usage() -> UsageMetrics {
    UsageMetrics::default()
}

macro_rules! resize_app {
    ($count:expr, $limiter:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($count as u32))
                .app_data(web::Data::new($limiter))
                .app_data(web::Data::new(test_usage()))
                .app_data(web::Data::new(tokio::sync::Semaphore::new(4)))
                .service(resize_image),
        )
        .await
    };
}

#[actix_web::test]
async fn security_headers_include_all_four() {
    let app = test::init_service(
        App::new()
            .wrap(security_headers())
            .route("/", web::get().to(|| async { HttpResponse::Ok().finish() })),
    )
    .await;
    let response = test::call_service(&app, test::TestRequest::get().uri("/").to_request()).await;
    let headers = response.headers();
    assert_eq!(headers.get("X-Content-Type-Options").unwrap(), "nosniff");
    assert_eq!(
        headers.get("Referrer-Policy").unwrap(),
        "strict-origin-when-cross-origin"
    );
    let csp = headers
        .get("Content-Security-Policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'self'"));
}

#[actix_web::test]
async fn resize_rejects_out_of_range_dimensions() {
    let app = resize_app!(1, RateLimitingMiddleware::new());
    for uri in ["/0/10", "/10/0", "/3001/10", "/10/3001"] {
        let response =
            test::call_service(&app, test::TestRequest::get().uri(uri).to_request()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body: serde_json::Value = test::read_body_json(response).await;
        assert_eq!(body["error"], "Invalid image dimensions");
        assert_eq!(
            body["message"],
            "Width and height must be between 1 and 3000 pixels"
        );
    }
}

#[actix_web::test]
async fn resize_accepts_boundary_dimensions_before_cache_lookup() {
    let app = resize_app!(u32::MAX, RateLimitingMiddleware::new());
    let response = test::call_service(
        &app,
        test::TestRequest::get().uri("/3000/3000").to_request(),
    )
    .await;
    assert_ne!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn resize_returns_429_when_rate_limit_exhausted() {
    let limiter = RateLimitingMiddleware {
        limiter: Arc::new(RateLimiter::direct(Quota::per_hour(
            NonZeroU32::new(1).unwrap(),
        ))),
        ..RateLimitingMiddleware::new()
    };
    let app = resize_app!(1, limiter);
    let first = test::call_service(&app, test::TestRequest::get().uri("/0/0").to_request()).await;
    assert_eq!(first.status(), StatusCode::BAD_REQUEST);
    let second = test::call_service(&app, test::TestRequest::get().uri("/0/0").to_request()).await;
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: serde_json::Value = test::read_body_json(second).await;
    assert_eq!(body["error"], "Too many requests");
    assert_eq!(body["retry_after"], "1 second");
}

fn request_from(address: &str) -> test::TestRequest {
    test::TestRequest::get()
        .uri("/0/0")
        .insert_header(("CF-Connecting-IP", address))
}

#[actix_web::test]
async fn one_address_runs_out_without_using_up_the_shared_limit() {
    let app = resize_app!(1, RateLimitingMiddleware::new());
    let mut refused = 0;
    // Twice the shared limit, so it would run out if refusals counted.
    for _ in 0..REQUESTS_PER_SECOND * 2 {
        let response = test::call_service(&app, request_from("203.0.113.7").to_request()).await;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(response.headers().get("Retry-After").unwrap(), "1");
            refused += 1;
        }
    }
    assert!(refused > 0);

    let other = test::call_service(&app, request_from("198.51.100.1").to_request()).await;
    assert_eq!(other.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn an_ipv6_network_counts_as_one_address() {
    let address = |value| client_address(&request_from(value).to_http_request());
    assert_eq!(address("2001:db8::1"), address("2001:db8::ffff:2"));
    assert_ne!(address("2001:db8::1"), address("2001:db8:0:1::1"));
    assert_ne!(address("203.0.113.7"), address("203.0.113.8"));
}

#[actix_web::test]
async fn idle_addresses_are_forgotten() {
    let limiter = RateLimitingMiddleware {
        by_address: RateLimiter::keyed(Quota::per_second(NonZeroU32::new(1000).unwrap())),
        ..RateLimitingMiddleware::new()
    };
    assert!(limiter.allows(&request_from("203.0.113.7").to_http_request()));
    assert_eq!(limiter.by_address.len(), 1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    limiter.forget_idle_addresses();
    assert_eq!(limiter.by_address.len(), 0);
}

#[actix_web::test]
async fn resize_returns_404_when_image_file_is_missing() {
    // Only a few dozen images exist, so a count of u32::MAX selects a missing file.
    let app = resize_app!(u32::MAX, RateLimitingMiddleware::new());
    let response =
        test::call_service(&app, test::TestRequest::get().uri("/5/5").to_request()).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(test::read_body(response).await, "Image not found");
}

#[actix_web::test]
async fn health_check_status_matches_body() {
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(SystemMonitor::new()))
            .service(health_check),
    )
    .await;
    let response =
        test::call_service(&app, test::TestRequest::get().uri("/health").to_request()).await;
    let status = response.status();
    let body: serde_json::Value = test::read_body_json(response).await;
    match body["status"].as_str().unwrap() {
        "healthy" => assert_eq!(status, StatusCode::OK),
        "unhealthy" => assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE),
        other => panic!("unexpected status {other}"),
    }
    for key in [
        "memory_usage_percent",
        "total_memory_kb",
        "used_memory_kb",
        "cpu_usage_percent",
    ] {
        assert!(body["metrics"].get(key).is_some(), "missing {key}");
    }
    assert!(body["timestamp"].is_string());
}

#[actix_web::test]
async fn system_monitor_refreshes_after_one_second() {
    let monitor = SystemMonitor::new();
    let stale = Instant::now() - Duration::from_secs(2);
    *monitor.last_update.lock().await = stale;
    let metrics = monitor.get_health_metrics().await;
    assert!(metrics["metrics"]["total_memory_kb"].as_u64().unwrap() > 0);
    assert!(*monitor.last_update.lock().await > stale);
}

#[actix_web::test]
async fn referer_domain_reads_the_host_or_nothing() {
    let domain = |req: test::TestRequest| referer_domain(&req.to_http_request());
    assert_eq!(domain(test::TestRequest::default()), None);
    assert_eq!(
        domain(
            test::TestRequest::default().insert_header(("Referer", "https://example.com/page?x=1"))
        )
        .as_deref(),
        Some("example.com")
    );
    assert_eq!(
        domain(test::TestRequest::default().insert_header(("Referer", "not a url"))),
        None
    );
}

#[actix_web::test]
async fn usage_counts_cache_results_time_and_referers() {
    let usage = UsageMetrics::default();
    usage.record(Some("example.com"), true, Duration::from_millis(250));
    usage.record(Some("example.com"), false, Duration::from_millis(750));
    usage.record(None, false, Duration::ZERO);
    let text = usage.render();
    assert!(text.contains("placedog_image_requests_total{cache=\"hit\"} 1\n"));
    assert!(text.contains("placedog_image_requests_total{cache=\"miss\"} 2\n"));
    assert!(text.contains("placedog_image_serving_seconds_total 1\n"));
    assert!(text.contains("placedog_image_requests_by_referer_total{referer=\"example.com\"} 2\n"));
    assert!(text.contains("placedog_image_requests_by_referer_total{referer=\"direct\"} 1\n"));
}

#[actix_web::test]
async fn usage_folds_referers_past_the_cap_into_other() {
    let usage = UsageMetrics::default();
    for i in 0..MAX_REFERER_DOMAINS {
        usage.record(Some(&format!("site{i}.example")), false, Duration::ZERO);
    }
    usage.record(Some("late.example"), false, Duration::ZERO);
    usage.record(Some("site0.example"), false, Duration::ZERO);
    let text = usage.render();
    assert!(!text.contains("late.example"));
    assert!(text.contains("{referer=\"other\"} 1\n"));
    assert!(text.contains("{referer=\"site0.example\"} 2\n"));
}

#[actix_web::test]
async fn usage_escapes_quotes_and_backslashes_in_labels() {
    let usage = UsageMetrics::default();
    usage.record(Some("a\"b\\c"), false, Duration::ZERO);
    assert!(usage.render().contains("{referer=\"a\\\"b\\\\c\"} 1\n"));
}

#[actix_web::test]
async fn metrics_endpoint_serves_prometheus_text() {
    let usage = web::Data::new(UsageMetrics::default());
    usage.record(None, true, Duration::ZERO);
    let app = test::init_service(App::new().app_data(usage).service(serve_metrics)).await;
    let response =
        test::call_service(&app, test::TestRequest::get().uri("/metrics").to_request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/plain"));
    let body = test::read_body(response).await;
    assert!(
        String::from_utf8_lossy(&body).contains("placedog_image_requests_total{cache=\"hit\"} 1")
    );
}

#[actix_web::test]
async fn content_security_policy_allows_no_third_party_or_inline_script() {
    let app = test::init_service(
        App::new()
            .wrap(security_headers())
            .route("/", web::get().to(|| async { HttpResponse::Ok().finish() })),
    )
    .await;
    let response = test::call_service(&app, test::TestRequest::get().uri("/").to_request()).await;
    let csp = response
        .headers()
        .get("Content-Security-Policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self';"));
    assert!(!csp.contains("unsafe-inline"));
    assert!(!csp.contains("google"));
}

#[actix_web::test]
async fn index_page_loads_no_third_party_script() {
    let html = fs::read_to_string("static/index.html").unwrap();
    assert!(!html.contains("<script"));
}

#[actix_web::test]
async fn count_images_counts_jpeg_and_jpg_case_insensitively() {
    let dir = std::env::temp_dir().join(format!("placedog-count-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    for name in ["a.jpeg", "b.JPG", "c.png", "d"] {
        fs::write(dir.join(name), b"").unwrap();
    }
    let count = count_images(dir.to_str().unwrap());
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(count, 2);
}

#[actix_web::test]
async fn count_images_returns_zero_for_missing_directory() {
    assert_eq!(count_images("./does-not-exist"), 0);
}

#[actix_web::test]
async fn configured_app_serves_routes_with_security_headers() {
    let app = test::init_service(
        App::new()
            .configure(|cfg| {
                configure_app(
                    cfg,
                    u32::MAX,
                    web::Data::new(SystemMonitor::new()),
                    web::Data::new(RateLimitingMiddleware::new()),
                    web::Data::new(test_usage()),
                    web::Data::new(tokio::sync::Semaphore::new(4)),
                )
            })
            .wrap(security_headers()),
    )
    .await;

    let health =
        test::call_service(&app, test::TestRequest::get().uri("/health").to_request()).await;
    assert!(health.headers().contains_key("X-Frame-Options"));
    assert!(health.status().is_success() || health.status() == StatusCode::SERVICE_UNAVAILABLE);

    let index = test::call_service(&app, test::TestRequest::get().uri("/").to_request()).await;
    assert_eq!(index.status(), StatusCode::OK);

    let missing = test::call_service(&app, test::TestRequest::get().uri("/5/5").to_request()).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[actix_web::test]
async fn store_cached_stops_at_the_byte_cap() {
    let dir = std::env::temp_dir().join(format!("placedog-cap-{}", rand::random::<u64>()));
    fs::create_dir_all(&dir).unwrap();
    let used = AtomicU64::new(0);
    let (a, b) = (dir.join("a"), dir.join("b"));
    assert!(store_cached(a.to_str().unwrap(), &[1; 6], &used, 10)
        .await
        .unwrap());
    assert!(!store_cached(b.to_str().unwrap(), &[2; 6], &used, 10)
        .await
        .unwrap());
    assert!(!b.exists());
    assert_eq!(used.load(Ordering::Relaxed), 6);
    fs::remove_dir_all(&dir).unwrap();
}

#[actix_web::test]
async fn store_cached_leaves_only_the_finished_file() {
    let dir = std::env::temp_dir().join(format!("placedog-tmp-{}", rand::random::<u64>()));
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("300");
    let used = AtomicU64::new(0);
    store_cached(target.to_str().unwrap(), b"png", &used, 10)
        .await
        .unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"png");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(&dir).unwrap();
}

#[actix_web::test]
async fn resize_waits_for_a_free_permit() {
    let permits = web::Data::new(tokio::sync::Semaphore::new(1));
    let held = permits.clone().into_inner().acquire_owned().await.unwrap();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(1u32))
            .app_data(web::Data::new(RateLimitingMiddleware::new()))
            .app_data(web::Data::new(test_usage()))
            .app_data(permits.clone())
            .service(resize_image),
    )
    .await;
    let uri = "/7/1999";
    let blocked = tokio::time::timeout(
        Duration::from_secs(4),
        test::call_service(&app, test::TestRequest::get().uri(uri).to_request()),
    )
    .await;
    assert!(blocked.is_err());
    drop(held);
    let response = test::call_service(&app, test::TestRequest::get().uri(uri).to_request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let _ = fs::remove_file(".cache/1/7/1999.jpg");
}
