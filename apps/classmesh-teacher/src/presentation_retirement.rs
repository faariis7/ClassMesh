use std::thread::JoinHandle;
use std::time::Duration;

/// Return the original handle on timeout so the terminal error can own it
/// until the executable shuts down.
pub(crate) async fn wait_for_sender_retirement<T>(
    timeout: Duration,
    sender: JoinHandle<T>,
) -> Result<JoinHandle<T>, JoinHandle<T>> {
    let wait = async {
        while !sender.is_finished() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    match tokio::time::timeout(timeout, wait).await {
        Ok(()) => Ok(sender),
        Err(_) => Err(sender),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn stalled_sender_remains_owned_after_timeout() {
        let (release, blocked) = std::sync::mpsc::channel();
        let sender = std::thread::spawn(move || blocked.recv().unwrap());
        let start = tokio::time::Instant::now();
        let deadline = Duration::from_secs(10);
        let sender = wait_for_sender_retirement(deadline, sender)
            .await
            .unwrap_err();
        assert!(!sender.is_finished());
        assert_eq!(tokio::time::Instant::now() - start, deadline);
        release.send(()).unwrap();
        sender.join().unwrap();
    }

    #[tokio::test]
    async fn finished_sender_is_returned_for_join() {
        let sender = std::thread::spawn(|| 42);
        let sender = wait_for_sender_retirement(Duration::from_secs(10), sender)
            .await
            .unwrap();
        assert_eq!(sender.join().unwrap(), 42);
    }
}
