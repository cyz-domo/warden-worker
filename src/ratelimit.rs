use std::cell::RefCell;
use std::collections::HashMap;

/// Prelogin answers with the stored account's real KDF type and iterations, so an
/// unauthenticated caller can use it to enumerate accounts and pick the cheapest
/// offline attack shape. Count requests per client address instead of answering
/// them at full cost.
const WINDOW_MILLIS: u64 = 60_000;
const MAX_PRELOGIN_REQUESTS: u32 = 30;
const MAX_AUTH_REQUESTS: u32 = 20;
const MAX_SEND_ACCESS_REQUESTS: u32 = 20;
const MAX_TRACKED_CLIENTS: usize = 4096;

thread_local! {
    // Counters live in the isolate that serves the request, so they cost no D1
    // writes and no cross-isolate coordination. A recycled isolate starts a fresh
    // window, which is acceptable for a best effort limit.
    static WINDOWS: RefCell<HashMap<String, (u64, u32)>> = RefCell::new(HashMap::new());
}

fn bucket_allowed(bucket: &str, client: Option<&str>, max_requests: u32) -> bool {
    // Without a client address every caller would share one bucket, so fail open.
    let Some(client) = client else {
        return true;
    };

    let window = js_sys::Date::now() as u64 / WINDOW_MILLIS;
    let key = format!("{bucket}:{client}");
    WINDOWS.with(|windows| {
        let mut windows = windows.borrow_mut();
        if windows.len() > MAX_TRACKED_CLIENTS {
            windows.retain(|_, seen_window| seen_window.0 == window);
            if windows.len() > MAX_TRACKED_CLIENTS {
                windows.clear();
            }
        }

        let entry = windows.entry(key).or_insert((window, 0));
        if entry.0 != window {
            entry.0 = window;
            entry.1 = 1;
            return true;
        }
        if entry.1 >= max_requests {
            return false;
        }
        entry.1 += 1;
        true
    })
}

pub fn prelogin_allowed(client: Option<&str>) -> bool {
    bucket_allowed("prelogin", client, MAX_PRELOGIN_REQUESTS)
}

pub fn auth_allowed(client: Option<&str>) -> bool {
    bucket_allowed("auth", client, MAX_AUTH_REQUESTS)
}

pub fn send_access_allowed(client: Option<&str>) -> bool {
    bucket_allowed("send_access", client, MAX_SEND_ACCESS_REQUESTS)
}
