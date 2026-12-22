use std::sync::Arc;

use super::*;
use crate::support::key;

fn secret(text: &str) -> Secret {
    serde_json::from_value(serde_json::Value::from(text)).expect("a JSON string")
}

fn ago(duration: Duration) -> Instant {
    Instant::now()
        .checked_sub(duration)
        .expect("an instant in the past")
}

#[test]
fn counts_characters_for_the_shortest_password() {
    assert!(secret("abcdefghijklmn").is_strong());
    assert!(!secret("abcdefghijklm").is_strong());
    assert!(secret(&"è".repeat(MIN_PASSWORD)).is_strong());
    assert!(!secret(&"è".repeat(MIN_PASSWORD - 1)).is_strong());
    assert_eq!(secret("text").as_str(), "text");
}

#[test]
fn remembers_keys_by_name_until_forgotten() {
    let remembered = Remembered::default();
    let unlocked = |key| Arc::new(UnlockedKey::unlock(&key, &crate::support::password()).unwrap());
    let first = unlocked(key());
    let second = unlocked(key());

    assert!(remembered.key("default").is_none());
    remembered.keep_key("default", first);
    remembered.keep_key("default", second.clone());
    let kept = remembered.key("default").expect("remembered");
    assert!(Arc::ptr_eq(&kept, &second));
    assert!(remembered.key("rule-1").is_none());

    remembered.forget();
    assert!(remembered.key("default").is_none());
}

#[test]
fn keeps_the_last_eight_passwords() {
    let remembered = Remembered::default();
    for index in 0..10 {
        remembered.keep_password(&secret(&format!("password {index}")));
    }
    remembered.keep_password(&secret("password 5"));

    let kept: Vec<String> = remembered
        .passwords()
        .iter()
        .map(|password| String::from_utf8_lossy(password.read().as_slice()).into_owned())
        .collect();
    let expected: Vec<String> = [2, 3, 4, 6, 7, 8, 9, 5]
        .iter()
        .map(|index| format!("password {index}"))
        .collect();
    assert_eq!(kept, expected);

    remembered.forget();
    assert!(remembered.passwords().is_empty());
}

#[test]
fn drops_what_was_remembered_too_long_ago() {
    let remembered = Remembered::default();
    remembered.keep_password(&secret("old password"));
    remembered.keep_key(
        "default",
        Arc::new(UnlockedKey::unlock(&key(), &crate::support::password()).unwrap()),
    );
    let past = ago(Duration::from_secs(1));
    remembered.passwords.lock().unwrap()[0].1 = past;
    remembered.keys.lock().unwrap()[0].2 = past;

    assert!(remembered.passwords().is_empty());
    assert!(remembered.key("default").is_none());
}

#[test]
fn doubles_the_wait_after_each_wrong_password() {
    let throttle = Throttle::default();
    assert_eq!(throttle.delay(), Duration::ZERO);

    let mut delays = Vec::new();
    for _ in 0..8 {
        throttle.failed();
        delays.push(throttle.delay().as_secs());
    }
    assert_eq!(delays, [1, 2, 4, 8, 16, 30, 30, 30]);

    throttle.succeeded();
    assert_eq!(throttle.delay(), Duration::ZERO);
}

#[test]
fn forgets_wrong_passwords_after_a_quiet_time() {
    let throttle = Throttle::default();
    throttle.failed();
    throttle.failed();
    throttle.failures.lock().unwrap().1 = Some(ago(Duration::from_secs(16 * 60)));

    assert_eq!(throttle.delay(), Duration::ZERO);
    throttle.failed();
    assert_eq!(throttle.delay(), Duration::from_secs(1));
}
